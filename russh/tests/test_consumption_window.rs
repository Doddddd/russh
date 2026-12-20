use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelWriteHalf, Disconnect, Error, ReceiveWindowMode, client,
};
use ssh_key::PrivateKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

const WINDOW: usize = 32 * 1024;
const DOWNSTREAM_BUFFER: usize = 1024;
// Tokio's copy_bidirectional uses one 8 KiB buffer in each direction.
const COPY_BUFFER: usize = 8 * 1024;
const BOUND: Duration = Duration::from_secs(5);
const ACK: &[u8] = b"received everything after resuming";

type DirectOpen = (Channel<server::Msg>, server::ChannelOpenHandle);

async fn direct_session() -> anyhow::Result<(
    client::Handle<Client>,
    mpsc::Receiver<DirectOpen>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
)> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (incoming_tx, incoming_rx) = mpsc::channel(1);
    let server = tokio::spawn(async move {
        let config = Arc::new(server::Config {
            keys: vec![PrivateKey::random(
                &mut rand::rng(),
                ssh_key::Algorithm::Ed25519,
            )?],
            window_size: WINDOW as u32,
            maximum_packet_size: 4096,
            channel_buffer_size: 1,
            receive_window_mode: ReceiveWindowMode::OnConsumption,
            ..Default::default()
        });
        server::run_stream(config, server_io, DirectServer(incoming_tx))
            .await?
            .await
    });

    let (received_tx, _) = watch::channel(0usize);
    let mut session = client::connect_stream(
        Arc::new(client::Config {
            window_size: WINDOW as u32,
            maximum_packet_size: 4096,
            channel_buffer_size: 1,
            receive_window_mode: ReceiveWindowMode::OnConsumption,
            ..Default::default()
        }),
        client_io,
        Client {
            forwarded_tx: None,
            slow_channel: None,
            received_tx,
        },
    )
    .await?;
    assert!(session.authenticate_none("user").await?.success());
    Ok((session, incoming_rx, server))
}

async fn direct_channels(
    session: &client::Handle<Client>,
    incoming: &mut mpsc::Receiver<DirectOpen>,
) -> anyhow::Result<(Channel<client::Msg>, Channel<server::Msg>)> {
    let (client, server) = tokio::join!(
        session.channel_open_direct_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001),
        async {
            let (channel, reply) = incoming.recv().await.context("server stopped")?;
            reply.accept().await;
            Ok::<_, anyhow::Error>(channel)
        }
    );
    Ok((client?, server?))
}

async fn echo_sibling(session: &client::Handle<Client>) -> anyhow::Result<()> {
    let mut sibling = session.channel_open_session().await?.into_stream();
    sibling.write_all(ACK).await?;
    sibling.shutdown().await?;
    let mut echoed = Vec::new();
    sibling.read_to_end(&mut echoed).await?;
    assert_eq!(echoed, ACK);
    Ok(())
}

#[tokio::test]
async fn direct_tcpip_backpressure_is_isolated_in_both_directions() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let (session, mut incoming, server) = direct_session().await?;
        let (mut client_channel, mut server_channel) =
            direct_channels(&session, &mut incoming).await?;

        // Fill both receive windows before either application starts reading.
        let upstream = vec![0x41; WINDOW];
        let downstream = vec![0x42; WINDOW];
        tokio::try_join!(
            client_channel.data(&upstream[..]),
            server_channel.data(&downstream[..])
        )?;
        session.send_ping().await?;
        session.rekey_soon().await?;
        for _ in 0..8 {
            echo_sibling(&session).await?;
        }
        assert_eq!(client_channel.writable_packet_size().await, 0);
        assert_eq!(server_channel.writable_packet_size().await, 0);

        let mut received = vec![0; WINDOW];
        server_channel
            .make_reader()
            .read_exact(&mut received)
            .await?;
        assert_eq!(received, upstream);
        client_channel
            .make_reader()
            .read_exact(&mut received)
            .await?;
        assert_eq!(received, downstream);
        // Reading replenishes the exhausted windows. EOF still allows a reply.
        client_channel.data(ACK).await?;
        client_channel.eof().await?;
        received.clear();
        server_channel
            .make_reader()
            .read_to_end(&mut received)
            .await?;
        assert_eq!(received, ACK);
        server_channel.data(ACK).await?;
        server_channel.eof().await?;
        received.clear();
        client_channel
            .make_reader()
            .read_to_end(&mut received)
            .await?;
        assert_eq!(received, ACK);
        let closing = Instant::now();
        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        server.await??;
        eprintln!(
            "direct-tcpip: buffered={WINDOW} B/direction, 8 siblings, shutdown={:?}",
            closing.elapsed()
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("a stalled direct-tcpip channel blocked its sibling or failed to resume")?
}

struct DirectServer(mpsc::Sender<DirectOpen>);

impl server::Handler for DirectServer {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.0
            .send((channel, reply))
            .await
            .map_err(|_| anyhow::anyhow!("the direct channel reader stopped"))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        server::Handler::channel_open_session(&mut Server, channel, reply, session).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_stream_backpressure_does_not_stall_siblings() -> anyhow::Result<()> {
    timeout(Duration::from_secs(20), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_handle_tx, server_handle_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                ..Default::default()
            });
            let session = server::run_stream(config, server_io, Server).await?;
            let _ = server_handle_tx.send(session.handle());
            session.await
        });

        let (forwarded_tx, forwarded_rx) = oneshot::channel();
        let (received_tx, mut received_rx) = watch::channel(0usize);
        let config = Arc::new(client::Config {
            window_size: WINDOW as u32,
            maximum_packet_size: 4096,
            channel_buffer_size: 1,
            receive_window_mode: ReceiveWindowMode::OnConsumption,
            ..Default::default()
        });
        let mut session = client::connect_stream(
            config,
            client_io,
            Client {
                forwarded_tx: Some(forwarded_tx),
                slow_channel: None,
                received_tx,
            },
        )
        .await?;
        assert!(session.authenticate_none("user").await?.success());
        session.tcpip_forward("127.0.0.1", 9000).await?;

        let server_handle = server_handle_rx.await?;
        let server_channel = server_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001)
            .await?;
        let client_channel = forwarded_rx.await?;
        let (downstream, mut destination) = tokio::io::duplex(DOWNSTREAM_BUFFER);
        let (blocked_tx, blocked_rx) = oneshot::channel();
        let copying = tokio::spawn(async move {
            let mut stream = client_channel.into_stream();
            let mut downstream = ObserveBlockedWrite {
                stream: downstream,
                blocked_tx: Some(blocked_tx),
            };
            tokio::io::copy_bidirectional(&mut stream, &mut downstream).await
        });

        let payload: Vec<u8> = (0..8 * WINDOW).map(|index| (index % 251) as u8).collect();
        let expected = payload.clone();
        let (sent_tx, mut sent_rx) = oneshot::channel();
        let transferring = tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(server_channel.into_stream());
            let send = async {
                writer.write_all(&payload).await?;
                let _ = sent_tx.send(());
                writer.shutdown().await
            };
            let receive = async {
                let mut reply = Vec::new();
                reader.read_to_end(&mut reply).await?;
                assert_eq!(
                    reply, ACK,
                    "the reverse direction must survive the data EOF"
                );
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(send, receive)
        });

        // The stream consumer is running. Its bounded destination actually filled
        // up, rather than the application neglecting to read the incoming Channel.
        timeout(BOUND, blocked_rx)
            .await
            .context("the forwarded stream never reached downstream backpressure")??;
        timeout(BOUND, async {
            while *received_rx.borrow_and_update() < WINDOW {
                received_rx.changed().await?;
            }
            Ok::<_, watch::error::RecvError>(())
        })
        .await
        .context("the session stopped dispatching before a receive window was delivered")??;

        for _ in 0..3 {
            timeout(BOUND, session.send_ping())
                .await
                .context("a slow forwarded stream blocked the keepalive reply")??;
            let mut sibling = timeout(BOUND, session.channel_open_session())
                .await
                .context("a slow forwarded stream blocked opening a sibling")??
                .into_stream();
            let message = b"a healthy sibling beside a backpressured stream";
            timeout(BOUND, async {
                sibling.write_all(message).await?;
                sibling.shutdown().await?;
                let mut echoed = Vec::new();
                sibling.read_to_end(&mut echoed).await?;
                assert_eq!(echoed, message);
                Ok::<_, io::Error>(())
            })
            .await
            .context("a slow forwarded stream blocked sibling data or EOF")??;
        }

        assert!(matches!(
            sent_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(
            *received_rx.borrow() <= WINDOW + COPY_BUFFER + DOWNSTREAM_BUFFER,
            "unread data exceeded the receive window and fixed forwarding buffers"
        );

        // Resume the destination and keep its reverse direction open after EOF.
        let mut received = Vec::new();
        destination.read_to_end(&mut received).await?;
        assert_eq!(received, expected);
        destination.write_all(ACK).await?;
        destination.shutdown().await?;
        transferring.await??;
        assert_eq!(copying.await??, (expected.len() as u64, ACK.len() as u64));
        assert_eq!(*received_rx.borrow(), expected.len());
        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("the forwarded-stream flow-control test timed out")?
}

#[tokio::test]
async fn handler_only_channels_return_credit_after_readers_are_dropped() -> anyhow::Result<()> {
    for retain_writer in [false, true] {
        timeout(BOUND, async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (server_handle_tx, server_handle_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let config = Arc::new(server::Config {
                    keys: vec![PrivateKey::random(
                        &mut rand::rng(),
                        ssh_key::Algorithm::Ed25519,
                    )?],
                    ..Default::default()
                });
                let session = server::run_stream(config, server_io, Server).await?;
                let _ = server_handle_tx.send(session.handle());
                session.await
            });

            let (received_tx, mut received_rx) = watch::channel(0usize);
            let config = Arc::new(client::Config {
                window_size: WINDOW as u32,
                maximum_packet_size: 4096,
                channel_buffer_size: 1,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            });
            let mut session = client::connect_stream(
                config,
                client_io,
                HandlerOnlyClient {
                    retain_writer,
                    retained_writer: None,
                    received_tx,
                },
            )
            .await?;
            assert!(session.authenticate_none("user").await?.success());
            session.tcpip_forward("127.0.0.1", 9000).await?;
            let server_handle = server_handle_rx.await?;
            let channel = server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001)
                .await?;
            let payload: Vec<u8> = (0..4 * WINDOW).map(|index| (index % 251) as u8).collect();
            channel.data(&payload[..]).await?;
            channel.eof().await?;
            while *received_rx.borrow_and_update() < payload.len() {
                received_rx.changed().await?;
            }
            assert_eq!(*received_rx.borrow(), payload.len());
            session.send_ping().await?;
            session
                .disconnect(Disconnect::ByApplication, "", "")
                .await?;
            server.await??;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| {
            format!("handler-only flow stalled with retain_writer={retain_writer}")
        })??;
    }
    Ok(())
}

#[tokio::test]
async fn consumption_window_preserves_window_adjusted_events() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: WINDOW as u32,
                maximum_packet_size: 4096,
                ..Default::default()
            });
            server::run_stream(config, server_io, Server).await?.await
        });
        let (forwarded_tx, _) = oneshot::channel();
        let (received_tx, _) = watch::channel(0usize);
        let config = Arc::new(client::Config {
            window_size: WINDOW as u32,
            maximum_packet_size: 4096,
            channel_buffer_size: 1,
            receive_window_mode: ReceiveWindowMode::OnConsumption,
            ..Default::default()
        });
        let mut session = client::connect_stream(
            config,
            client_io,
            Client {
                forwarded_tx: Some(forwarded_tx),
                slow_channel: None,
                received_tx,
            },
        )
        .await?;
        assert!(session.authenticate_none("user").await?.success());
        let channel = session.channel_open_session().await?;
        let (mut reader, writer) = channel.split();
        let payload: Vec<u8> = (0..4 * WINDOW).map(|index| (index % 251) as u8).collect();
        let send = async {
            writer.data(&payload[..]).await?;
            writer.eof().await
        };
        let receive = async {
            let mut received = Vec::new();
            let mut adjustments = 0;
            while let Some(message) = reader.wait().await {
                match message {
                    ChannelMsg::Data { data } => received.extend_from_slice(&data),
                    ChannelMsg::WindowAdjusted { .. } => adjustments += 1,
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    other => anyhow::bail!("unexpected channel message {other:?}"),
                }
            }
            anyhow::ensure!(
                adjustments > 0,
                "window adjustment events were not delivered"
            );
            assert_eq!(received, payload);
            Ok::<_, anyhow::Error>(())
        };
        let (sent, received) = tokio::join!(send, receive);
        sent?;
        received?;
        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("window adjustment event test timed out")?
}

#[tokio::test]
async fn half_window_threshold_batches_window_adjust_packets() -> anyhow::Result<()> {
    timeout(BOUND, async {
        const LARGE_WINDOW: usize = 240 * 1024;
        let (client_io, server_io) = tokio::io::duplex(512 * 1024);
        let (adjust_tx, mut adjust_rx) = mpsc::unbounded_channel::<u32>();

        struct AdjustServer(mpsc::UnboundedSender<u32>);
        impl server::Handler for AdjustServer {
            type Error = anyhow::Error;
            async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }
            async fn channel_open_session(
                &mut self,
                channel: Channel<server::Msg>,
                reply: server::ChannelOpenHandle,
                _: &mut server::Session,
            ) -> Result<(), Self::Error> {
                reply.accept().await;
                tokio::spawn(async move {
                    let payload = vec![0x5a; LARGE_WINDOW];
                    channel.data(&payload[..]).await?;
                    channel.eof().await
                });
                Ok(())
            }
            async fn window_adjusted(
                &mut self,
                _: ChannelId,
                new_size: u32,
                _: &mut server::Session,
            ) -> Result<(), Self::Error> {
                let _ = self.0.send(new_size);
                Ok(())
            }
        }

        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            });
            server::run_stream(config, server_io, AdjustServer(adjust_tx))
                .await?
                .await
        });

        let (received_tx, _) = watch::channel(0usize);
        let mut session = client::connect_stream(
            Arc::new(client::Config {
                window_size: LARGE_WINDOW as u32,
                maximum_packet_size: 32 * 1024,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            }),
            client_io,
            Client {
                forwarded_tx: None,
                slow_channel: None,
                received_tx,
            },
        )
        .await?;
        assert!(session.authenticate_none("user").await?.success());
        let mut channel = session.channel_open_session().await?;
        let mut reader = channel.make_reader();

        // Read 10 x 10 KiB = 100 KiB (< 120 KiB half-window threshold).
        let mut buf = vec![0u8; 10 * 1024];
        for _ in 0..10 {
            reader.read_exact(&mut buf).await?;
        }
        session.send_ping().await?;
        assert!(
            adjust_rx.try_recv().is_err(),
            "window adjustments emitted before reaching half-window threshold"
        );

        // Next 20 KiB crosses 120 KiB and triggers one batched adjustment.
        reader.read_exact(&mut buf).await?;
        reader.read_exact(&mut buf).await?;
        let adjusted = timeout(BOUND, adjust_rx.recv())
            .await?
            .context("expected batched window adjustment")?;
        assert_eq!(adjusted, (LARGE_WINDOW / 2) as u32);
        assert!(adjust_rx.try_recv().is_err());

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await?;
        assert_eq!(rest.len(), LARGE_WINDOW - 120 * 1024);
        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("half-window batching test timed out")?
}

#[tokio::test]
async fn interleaved_small_stdout_stderr_and_post_eof_exit_status_succeed() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        struct InterleavedServer;
        impl server::Handler for InterleavedServer {
            type Error = anyhow::Error;
            async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }
            async fn channel_open_session(
                &mut self,
                channel: Channel<server::Msg>,
                reply: server::ChannelOpenHandle,
                _: &mut server::Session,
            ) -> Result<(), Self::Error> {
                reply.accept().await;
                tokio::spawn(async move {
                    for i in 0..2000 {
                        if i % 2 == 0 {
                            channel.data(&b"a"[..]).await?;
                        } else {
                            channel.extended_data(1, &b"b"[..]).await?;
                        }
                    }
                    channel.eof().await?;
                    channel.exit_status(7).await?;
                    channel.close().await
                });
                Ok(())
            }
        }

        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: 64 * 1024,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            });
            server::run_stream(config, server_io, InterleavedServer)
                .await?
                .await
        });

        let (received_tx, _) = watch::channel(0usize);
        let mut session = client::connect_stream(
            Arc::new(client::Config {
                window_size: 64 * 1024,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            }),
            client_io,
            Client {
                forwarded_tx: None,
                slow_channel: None,
                received_tx,
            },
        )
        .await?;
        assert!(session.authenticate_none("user").await?.success());
        let mut channel = session.channel_open_session().await?;

        let mut stdout = Vec::new();
        channel.make_reader().read_to_end(&mut stdout).await?;
        assert_eq!(stdout.len(), 1000);
        assert!(matches!(
            channel.wait().await,
            Some(ChannelMsg::ExitStatus { exit_status: 7 })
        ));
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Close)));
        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("interleaved stdout/stderr test timed out")?
}

#[tokio::test]
async fn local_consumption_does_not_reset_inactivity_timeout() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: WINDOW as u32,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            });
            let _ = server::run_stream(config, server_io, Server).await?.await;
            Ok::<_, anyhow::Error>(())
        });

        let (received_tx, _) = watch::channel(0usize);
        let mut session = client::connect_stream(
            Arc::new(client::Config {
                window_size: WINDOW as u32,
                maximum_packet_size: 4096,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                inactivity_timeout: Some(Duration::from_millis(500)),
                ..Default::default()
            }),
            client_io,
            Client {
                forwarded_tx: None,
                slow_channel: None,
                received_tx,
            },
        )
        .await?;
        assert!(session.authenticate_none("user").await?.success());
        let mut channel = session.channel_open_session().await?;
        let data = vec![0x33; 16 * 1024];
        channel.data(&data[..]).await?;
        let mut echoed = vec![0u8; 16 * 1024];
        session.send_ping().await?;
        // Read after most of the timeout has elapsed, triggering only a local dirty flush.
        tokio::time::sleep(Duration::from_millis(300)).await;
        channel.make_reader().read_exact(&mut echoed).await?;
        assert_eq!(echoed, data);

        // The original deadline expires, but a deadline reset by consumption would not.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ping_res = session.send_ping().await;
        assert!(
            ping_res.is_err(),
            "session remained alive past inactivity timeout"
        );
        let _ = server.await;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("inactivity timeout test timed out")?
}

struct Server;

impl server::Handler for Server {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        _: &mut u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
            tokio::io::copy(&mut reader, &mut writer).await?;
            writer.shutdown().await
        });
        Ok(())
    }
}

struct Client {
    forwarded_tx: Option<oneshot::Sender<Channel<client::Msg>>>,
    slow_channel: Option<ChannelId>,
    received_tx: watch::Sender<usize>,
}

struct HandlerOnlyClient {
    retain_writer: bool,
    retained_writer: Option<ChannelWriteHalf<client::Msg>>,
    received_tx: watch::Sender<usize>,
}

impl client::Handler for HandlerOnlyClient {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if self.retain_writer {
            let (reader, writer) = channel.split();
            drop(reader);
            self.retained_writer = Some(writer);
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let offset = *self.received_tx.borrow();
        anyhow::ensure!(
            data.iter()
                .enumerate()
                .all(|(index, byte)| *byte == ((offset + index) % 251) as u8),
            "handler received corrupted or reordered bytes"
        );
        self.received_tx.send_modify(|count| *count += data.len());
        Ok(())
    }
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.slow_channel = Some(channel.id());
        reply.accept().await;
        self.forwarded_tx
            .take()
            .context("unexpected second forwarded channel")?
            .send(channel)
            .map_err(|_| anyhow::anyhow!("the forwarding worker stopped"))
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) == self.slow_channel {
            self.received_tx.send_modify(|count| *count += data.len());
        }
        Ok(())
    }
}

struct ObserveBlockedWrite {
    stream: DuplexStream,
    blocked_tx: Option<oneshot::Sender<()>>,
}

impl AsyncRead for ObserveBlockedWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ObserveBlockedWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if result.is_pending()
            && let Some(blocked_tx) = self.blocked_tx.take()
        {
            let _ = blocked_tx.send(());
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct ProbeConnection {
    client: client::Handle<ProbeClient>,
    incoming: mpsc::Receiver<Channel<server::Msg>>,
    server: tokio::task::JoinHandle<Result<(), Error>>,
}

impl ProbeConnection {
    async fn new(
        client_io: DuplexStream,
        server_io: DuplexStream,
        window_size: u32,
        maximum_packet_size: u32,
        clear: bool,
    ) -> anyhow::Result<Self> {
        let preferred = if clear {
            // Test-only clear packets let the relay forge a peer flow-control violation.
            russh::Preferred {
                cipher: std::borrow::Cow::Borrowed(&[russh::cipher::CLEAR]),
                compression: std::borrow::Cow::Borrowed(&[russh::compression::NONE]),
                ..Default::default()
            }
        } else {
            russh::Preferred::default()
        };
        let (incoming_tx, incoming) = mpsc::channel(1);
        let config = Arc::new(server::Config {
            keys: vec![PrivateKey::random(
                &mut rand::rng(),
                ssh_key::Algorithm::Ed25519,
            )?],
            window_size,
            maximum_packet_size,
            receive_window_mode: ReceiveWindowMode::OnConsumption,
            preferred: preferred.clone(),
            ..Default::default()
        });
        let server = tokio::spawn(async move {
            server::run_stream(
                config,
                server_io,
                ProbeServer {
                    incoming: incoming_tx,
                },
            )
            .await?
            .await
        });
        let mut client = client::connect_stream(
            Arc::new(client::Config {
                window_size,
                maximum_packet_size,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                preferred,
                ..Default::default()
            }),
            client_io,
            ProbeClient,
        )
        .await?;
        assert!(client.authenticate_none("user").await?.success());
        Ok(Self {
            client,
            incoming,
            server,
        })
    }
}

struct ProbeServer {
    incoming: mpsc::Sender<Channel<server::Msg>>,
}

impl server::Handler for ProbeServer {
    type Error = Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.incoming
            .send(channel)
            .await
            .map_err(|_| Error::SendError)
    }
}

struct ProbeClient;

impl client::Handler for ProbeClient {
    type Error = Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

// The normal send API obeys the peer's window. A clear-packet relay instead
// enlarges one otherwise valid DATA/EXTENDED_DATA packet on the wire.
async fn relay_window_violation(
    mut reader: tokio::io::ReadHalf<DuplexStream>,
    mut writer: tokio::io::WriteHalf<DuplexStream>,
    extended: bool,
    window: u32,
) -> io::Result<()> {
    loop {
        let byte = reader.read_u8().await?;
        writer.write_u8(byte).await?;
        if byte == b'\n' {
            break;
        }
    }
    let mut injected = false;
    loop {
        let length = match reader.read_u32().await {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut packet = vec![0; length as usize];
        reader.read_exact(&mut packet).await?;
        let message_type = if extended { 95 } else { 94 };
        if !injected && packet[1] == message_type {
            let data_offset = if extended { 9 } else { 5 };
            let mut payload = packet[1..1 + data_offset].to_vec();
            payload.extend_from_slice(&(window + 1).to_be_bytes());
            payload.resize(payload.len() + window as usize + 1, 0x5a);
            let mut padding = 8 - ((5 + payload.len()) % 8);
            if padding < 4 {
                padding += 8;
            }
            packet.clear();
            packet.push(padding as u8);
            packet.extend_from_slice(&payload);
            packet.resize(packet.len() + padding, 0);
            injected = true;
        }
        writer.write_u32(packet.len() as u32).await?;
        writer.write_all(&packet).await?;
    }
}

#[tokio::test]
async fn peer_window_violation_disconnects_with_inconsistent_error() -> anyhow::Result<()> {
    timeout(BOUND, async {
        for receiver_is_client in [false, true] {
            for extended in [false, true] {
                const PEER_WINDOW: u32 = 4096;
                let (client_io, client_relay) = tokio::io::duplex(64 * 1024);
                let (server_relay, server_io) = tokio::io::duplex(64 * 1024);
                let (mut client_read, mut client_write) = tokio::io::split(client_relay);
                let (mut server_read, mut server_write) = tokio::io::split(server_relay);
                let relays = if receiver_is_client {
                    (
                        tokio::spawn(async move {
                            tokio::io::copy(&mut client_read, &mut server_write)
                                .await
                                .map(|_| ())
                        }),
                        tokio::spawn(relay_window_violation(
                            server_read,
                            client_write,
                            extended,
                            PEER_WINDOW,
                        )),
                    )
                } else {
                    (
                        tokio::spawn(relay_window_violation(
                            client_read,
                            server_write,
                            extended,
                            PEER_WINDOW,
                        )),
                        tokio::spawn(async move {
                            tokio::io::copy(&mut server_read, &mut client_write)
                                .await
                                .map(|_| ())
                        }),
                    )
                };
                let mut connection =
                    ProbeConnection::new(client_io, server_io, PEER_WINDOW, 8192, true).await?;
                let client_channel = connection.client.channel_open_session().await?;
                let server_channel = connection.incoming.recv().await.context("server stopped")?;
                let result = if receiver_is_client {
                    if extended {
                        server_channel.extended_data(1, &b"x"[..]).await?;
                    } else {
                        server_channel.data(&b"x"[..]).await?;
                    }
                    let result = connection.client.await;
                    relays.0.abort();
                    relays.1.abort();
                    let _ = connection.server.await?;
                    result
                } else {
                    if extended {
                        client_channel.extended_data(1, &b"x"[..]).await?;
                    } else {
                        client_channel.data(&b"x"[..]).await?;
                    }
                    let result = connection.server.await?;
                    relays.0.abort();
                    relays.1.abort();
                    let _ = connection.client.await;
                    result
                };
                assert!(
                    matches!(result, Err(Error::Inconsistent)),
                    "receiver_is_client={receiver_is_client}, extended={extended}: {result:?}"
                );
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("a peer receive-window violation did not disconnect promptly")?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_both_channel_streams_with_pending_data_does_not_deadlock() -> anyhow::Result<()> {
    struct BothSidesServer {
        incoming: mpsc::Sender<Channel<server::Msg>>,
        received_tx: watch::Sender<usize>,
    }

    impl server::Handler for BothSidesServer {
        type Error = anyhow::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let _ = self.incoming.send(channel).await;
            Ok(())
        }

        async fn data(
            &mut self,
            _: ChannelId,
            data: &[u8],
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.received_tx.send_modify(|total| *total += data.len());
            Ok(())
        }
    }

    struct BothSidesClient {
        received_tx: watch::Sender<usize>,
    }

    impl client::Handler for BothSidesClient {
        type Error = anyhow::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn data(
            &mut self,
            _: ChannelId,
            data: &[u8],
            _: &mut client::Session,
        ) -> Result<(), Self::Error> {
            self.received_tx.send_modify(|total| *total += data.len());
            Ok(())
        }
    }

    timeout(BOUND, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (incoming_tx, mut incoming_rx) = mpsc::channel(4);
        let (server_handle_tx, server_handle_rx) = oneshot::channel();
        let (server_received_tx, mut server_received_rx) = watch::channel(0usize);
        let (client_received_tx, mut client_received_rx) = watch::channel(0usize);

        let server = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: WINDOW as u32,
                maximum_packet_size: 4096,
                channel_buffer_size: 1,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            });
            let session = server::run_stream(
                config,
                server_io,
                BothSidesServer {
                    incoming: incoming_tx,
                    received_tx: server_received_tx,
                },
            )
            .await?;
            let _ = server_handle_tx.send(session.handle());
            session.await
        });

        let mut client = client::connect_stream(
            Arc::new(client::Config {
                window_size: WINDOW as u32,
                maximum_packet_size: 4096,
                channel_buffer_size: 1,
                receive_window_mode: ReceiveWindowMode::OnConsumption,
                ..Default::default()
            }),
            client_io,
            BothSidesClient {
                received_tx: client_received_tx,
            },
        )
        .await?;
        assert!(client.authenticate_none("user").await?.success());
        let server_handle = server_handle_rx.await.context("server handle dropped")?;

        let client_channel = client.channel_open_session().await?;
        let server_channel = incoming_rx.recv().await.context("server stopped")?;
        let client_id = client_channel.id();
        let server_id = server_channel.id();
        let client_stream = client_channel.into_stream();
        let server_stream = server_channel.into_stream();

        // Queue more than one window on both sides so both event loops pause
        // their normal outbound queues with pending_data non-empty.
        let payload = vec![0x5au8; WINDOW * 2];
        client
            .data(client_id, payload.clone())
            .await
            .map_err(|_| anyhow::anyhow!("client data failed"))?;
        server_handle
            .data(server_id, payload)
            .await
            .map_err(|_| anyhow::anyhow!("server data failed"))?;

        while *server_received_rx.borrow_and_update() < WINDOW {
            server_received_rx.changed().await?;
        }
        while *client_received_rx.borrow_and_update() < WINDOW {
            client_received_rx.changed().await?;
        }

        drop(client_stream);
        drop(server_stream);

        client.send_ping().await?;

        // Bidirectional sibling traffic proves both sessions cleared
        // `has_any_pending_data()` and resumed their normal outbound queues.
        let sibling = client.channel_open_session().await?;
        let mut server_sibling = incoming_rx.recv().await.context("server stopped")?;
        let mut sibling_stream = sibling.into_stream();
        sibling_stream.write_all(ACK).await?;
        sibling_stream.shutdown().await?;
        let mut received = Vec::new();
        server_sibling
            .make_reader()
            .read_to_end(&mut received)
            .await?;
        assert_eq!(received, ACK);
        server_sibling.data_bytes(ACK).await?;
        server_sibling.eof().await?;
        let mut echoed = Vec::new();
        sibling_stream.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, ACK);
        drop(sibling_stream);
        loop {
            match server_sibling.wait().await {
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                Some(ChannelMsg::Close) => break,
                other => anyhow::bail!("expected sibling close, got {other:?}"),
            }
        }
        drop(server_sibling);
        client.send_ping().await?;

        client.disconnect(Disconnect::ByApplication, "", "").await?;
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("dropping both saturated ChannelStreams deadlocked the session")?
}
