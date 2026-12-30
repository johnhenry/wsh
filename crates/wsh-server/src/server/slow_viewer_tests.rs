//! A session's output on its whole way from the pump to its clients while one of them, which does not keep up, is cut off: the order in
//! which the tasks on that way get their turn must not matter. Each seed is another order, on paused time.

use super::*;
use crate::auth::KeyPermissions;
use crate::session::{output_queue::AttachmentQueue, Attachment};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

const PIECE: usize = 16 * 1024;
/// More than the connection takes and the 32 MiB that may wait before it.
const OUTPUT: usize = 48 * 1024 * 1024;

/// Let others go first, or not; now and then for as long as the timers on the way take.
async fn turn(rng: &mut StdRng) {
    match rng.gen_range(0..200) {
        0 => tokio::time::sleep(Duration::from_millis(rng.gen_range(0..450))).await,
        n => {
            for _ in 0..n % 4 {
                tokio::task::yield_now().await;
            }
        }
    }
}

/// The part of the session loop that writes: what waits for the client, what QMux has to send, and what the client sends.
async fn write_to_client(
    mut ws: WebSocketStream<websocket::BoxedWsIo>,
    qmux: Arc<QMuxConnection>,
    mut outbound_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut peer_rx: mpsc::Receiver<Envelope>,
    mut rng: StdRng,
) {
    let (_outbox, mut relayed, ended) = Outbox::new();
    let seal = SealGate::default();
    loop {
        turn(&mut rng).await;
        tokio::select! {
            Some(envelope) = next_for_client(&mut peer_rx, &mut relayed) => {
                let write = write_control(&qmux, &seal, 0, frame_encode(&envelope).unwrap());
                if !write_while_serving(write, &mut ws, &mut outbound_rx, &qmux, &ended).await.unwrap() {
                    return;
                }
            }
            Some(bytes) = outbound_rx.recv() => websocket::ws_send_raw(&mut ws, &bytes).await.unwrap(),
            received = websocket::ws_recv_raw(&mut ws) => match received {
                Ok(Some(data)) => qmux.receive_bytes(&data),
                _ => return,
            },
        }
    }
}

/// Connect a client. Returns the way to it, and what it gets. One that is `stuck` gives no room for more until `go`.
async fn client(
    seed: u64,
    stuck: Option<Arc<Notify>>,
) -> (
    mpsc::Sender<Envelope>,
    mpsc::UnboundedReceiver<Envelope>,
    tokio::task::JoinHandle<()>,
) {
    let mut rng = StdRng::seed_from_u64(seed);
    let connection = |is_client, metered| {
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let config = QMuxConnectionConfig {
            is_client,
            grant_consumed: metered,
            ..Default::default()
        };
        let send = move |bytes: &[u8]| drop(out_tx.send(bytes.to_vec()));
        let qmux = Arc::new(QMuxConnection::new(config, send, event_tx));
        qmux.send_handshake().unwrap();
        (qmux, out_rx, event_rx)
    };
    let (host, host_out, mut host_events) = connection(false, false);
    let (peer, mut peer_out, mut peer_events) = connection(true, stuck.is_some());
    let (near, far) = tokio::io::duplex(rng.gen_range(1..200) * 1024);
    let near: websocket::BoxedWsIo = Box::new(near);
    let far: websocket::BoxedWsIo = Box::new(far);
    let near = WebSocketStream::from_raw_socket(near, Role::Server, None).await;
    let mut far = WebSocketStream::from_raw_socket(far, Role::Client, None).await;

    let (peer_tx, peer_rx) = mpsc::channel(crate::relay::bridges::PEER_QUEUE_DEPTH);
    let hosting = tokio::spawn(write_to_client(
        near,
        host,
        host_out,
        peer_rx,
        StdRng::seed_from_u64(rng.gen()),
    ));
    let stream = peer.open_stream().await.unwrap();
    peer.write_stream(stream, b"x").await.unwrap();
    let (got_tx, got_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut decoder = FrameDecoder::new();
        let mut taken = 0;
        loop {
            turn(&mut rng).await;
            let go = async {
                match &stuck {
                    Some(go) => go.notified().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = go => peer.consumed(stream, std::mem::take(&mut taken)),
                Some(bytes) = peer_out.recv() => {
                    if websocket::ws_send_raw(&mut far, &bytes).await.is_err() { return; }
                }
                received = websocket::ws_recv_raw(&mut far) => match received {
                    Ok(Some(data)) => peer.receive_bytes(&data),
                    _ => return,
                },
                Some(event) = peer_events.recv() => {
                    if let QMuxEvent::StreamData { data, .. } = event {
                        taken += data.len();
                        for message in decoder.feed_raw(&data) {
                            let _ = got_tx.send(decode_envelope(&message).unwrap());
                        }
                    }
                }
            }
        }
    });
    // The client's stream is there once its first byte is.
    assert!(host_events.recv().await.is_some());
    (peer_tx, got_rx, hosting)
}

async fn attach(
    server: &SessionManager,
    id: &str,
    conn_id: u64,
    mode: &str,
    to: mpsc::Sender<Envelope>,
) {
    let (tx, rx) = AttachmentQueue::new();
    let attachment = Attachment {
        conn_id: Some(conn_id),
        channel_id: conn_id as u32,
        mode: mode.into(),
        username: "alice".into(),
        identity: "fp".into(),
        basis: None,
        tx,
        input: None,
        input_count: None,
    };
    server.add_attachment(id, attachment, None).await.unwrap();
    WshServer::spawn_attachment_forwarder(rx, to, None);
}

/// What else happens while the slow one falls behind.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Meanwhile {
    Nothing,
    /// The slow one reads again just when it may be cut off.
    ItReads,
    /// Its connection goes just then.
    ItGoes,
    /// Others look at the sessions, attach and leave, and the program writes to its stderr.
    Traffic,
}

async fn one_order(seed: u64, meanwhile: Meanwhile) {
    let mut rng = StdRng::seed_from_u64(seed);
    let sessions = Arc::new(SessionManager::new(8, 3600, 3600));
    let id = sessions
        .create(
            "alice".into(),
            "fp".into(),
            KeyPermissions::from_options("fp".into(), None),
            Some("exit"),
            80,
            24,
            None,
            None,
            true,
        )
        .await
        .unwrap();
    let go = Arc::new(Notify::new());
    let (to_owner, mut owner_got, _) = client(rng.gen(), None).await;
    let (to_viewer, _viewer_got, viewer) = client(rng.gen(), Some(go.clone())).await;
    attach(&sessions, &id, 1, "control", to_owner).await;
    attach(&sessions, &id, 2, "readonly", to_viewer).await;

    let pump = tokio::spawn({
        let (sessions, id, mut rng) = (
            sessions.clone(),
            id.clone(),
            StdRng::seed_from_u64(rng.gen()),
        );
        async move {
            for _ in 0..OUTPUT / PIECE {
                turn(&mut rng).await;
                assert!(sessions.push_output(&id, &[7; PIECE]).await);
            }
        }
    });
    let other = tokio::spawn({
        let (sessions, id, mut rng) = (
            sessions.clone(),
            id.clone(),
            StdRng::seed_from_u64(rng.gen()),
        );
        async move {
            let around = Duration::from_millis(rng.gen_range(0..5_000));
            match meanwhile {
                Meanwhile::Nothing => {}
                Meanwhile::ItReads => {
                    tokio::time::sleep(around).await;
                    go.notify_one();
                }
                Meanwhile::ItGoes => {
                    tokio::time::sleep(around).await;
                    viewer.abort();
                    turn(&mut rng).await;
                    sessions.detach_connection(2).await;
                }
                Meanwhile::Traffic => loop {
                    tokio::time::sleep(Duration::from_millis(rng.gen_range(1..90))).await;
                    sessions.list().await;
                    sessions.push_stderr(&id, b"e").await;
                    let (tx, _rx) = mpsc::channel(1);
                    attach(&sessions, &id, 3, "readonly", tx).await;
                    turn(&mut rng).await;
                    sessions.detach_connection(3).await;
                },
            }
        }
    });

    let mut got = 0;
    let all = async {
        while got < OUTPUT {
            if let Payload::SessionData(d) =
                owner_got.recv().await.expect("the owner stays").payload
            {
                got += d.data.len();
            }
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(120), all).await;
    assert!(
        in_time.is_ok(),
        "{meanwhile:?}, order {seed}: the output stopped at {got} bytes"
    );
    pump.await.unwrap();
    other.abort();
    if meanwhile != Meanwhile::ItReads {
        let viewer =
            |s: &crate::session::Session| Ok(s.attachments.iter().any(|a| a.conn_id == Some(2)));
        assert!(!sessions.with_session(&id, viewer).await.unwrap());
    }
}

#[tokio::test(start_paused = true)]
async fn the_owner_gets_all_output_in_whatever_order_things_happen_when_a_slow_viewer_is_ended() {
    let orders = std::env::var("WSH_TEST_ORDERS").map_or(2, |n| n.parse().unwrap());
    for seed in 0..orders {
        for meanwhile in [
            Meanwhile::Nothing,
            Meanwhile::ItReads,
            Meanwhile::ItGoes,
            Meanwhile::Traffic,
        ] {
            one_order(seed, meanwhile).await;
        }
    }
}
