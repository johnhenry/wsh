//! The output of a command on pipes once the command has ended: all of it arrives, and nobody else can keep the session open with it.

use super::*;
use crate::auth::KeyPermissions;
use crate::session::{output_queue::AttachmentQueue, Attachment};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

static HELD: Mutex<Option<HashMap<String, Arc<Semaphore>>>> = Mutex::new(None);

/// A reader comes by here when it has delivered what it read, before it reads again. It waits if its session is held.
pub(super) async fn between_reads(session_id: &str) {
    let held = HELD
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|h| h.get(session_id).cloned());
    if let Some(held) = held {
        let _ = held.acquire().await;
    }
}

/// A command that runs, and what its client gets.
struct Running {
    sessions: Arc<SessionManager>,
    id: String,
    got: mpsc::Receiver<Envelope>,
    held: Arc<Semaphore>,
}

/// Its readers stand still after each piece while it is `held`.
async fn run(command: &str, held: bool) -> Running {
    let sessions = Arc::new(SessionManager::new(8, 3600, 3600));
    let key = KeyPermissions::from_options("fp".into(), None);
    let id = sessions
        .create(
            "alice".into(),
            "fp".into(),
            key,
            Some(command),
            80,
            24,
            None,
            None,
            true,
        )
        .await
        .unwrap();
    let (tx, rx) = AttachmentQueue::new();
    let attachment = Attachment {
        conn_id: Some(1),
        channel_id: 1,
        mode: "control".into(),
        username: "alice".into(),
        identity: "fp".into(),
        basis: None,
        tx,
        input: None,
        input_count: None,
    };
    sessions
        .add_attachment(&id, attachment, None)
        .await
        .unwrap();
    let route = |s: &mut crate::session::Session| {
        s.stderr_route = Some((1, 2));
        Ok(())
    };
    sessions.with_session_mut(&id, route).await.unwrap();
    let (to, got) = mpsc::channel(1);
    WshServer::spawn_attachment_forwarder(rx, to, None);
    let gate = Arc::new(Semaphore::new(if held { 0 } else { 1 }));
    HELD.lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(id.clone(), gate.clone());
    WshServer::pump_pipe_output(sessions.clone(), id.clone());
    Running {
        sessions,
        id,
        got,
        held: gate,
    }
}

impl Running {
    /// Read until the exit: the output, and the exit status.
    async fn rest(&mut self) -> (Vec<u8>, i32) {
        let mut out = Vec::new();
        let all = async {
            loop {
                match self.got.recv().await.expect("the exit comes first").payload {
                    Payload::SessionData(d) => out.extend_from_slice(&d.data),
                    Payload::Exit(e) => return e.code,
                    _ => {}
                }
            }
        };
        let code = tokio::time::timeout(Duration::from_secs(20), all)
            .await
            .expect("the session ends");
        (out, code)
    }
}

#[tokio::test]
async fn the_output_is_whole_also_when_its_reader_is_between_two_reads_for_long() {
    for to in ["", ">&2"] {
        let mut run = run(
            &format!("{{ head -c 40000 /dev/zero; printf end; }} {to}; exit 3"),
            true,
        )
        .await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        run.held.add_permits(1);
        let (out, code) = run.rest().await;
        assert_eq!((out.len(), code), (40_003, 3), "{to}");
        assert!(out.ends_with(b"end"));
    }
}

#[tokio::test]
async fn the_output_is_whole_when_the_client_reads_late() {
    let mut run = run("head -c 3000000 /dev/zero; printf end; exit 3", false).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let (out, code) = run.rest().await;
    assert_eq!((out.len(), code), (3_000_003, 3));
}

#[tokio::test]
async fn a_background_process_does_not_keep_the_session_open() {
    for background in ["sleep 15", "while echo more; do sleep 0.2; done", "yes"] {
        let since = Instant::now();
        let mut run = run(
            &format!("printf x; ({background}) 2>/dev/null & exit 4"),
            false,
        )
        .await;
        let (out, code) = run.rest().await;
        assert_eq!((out.first(), code), (Some(&b'x'), 4), "{background}");
        assert!(
            since.elapsed() < Duration::from_secs(8),
            "{background}: {:?}",
            since.elapsed()
        );
    }
}

#[tokio::test]
async fn a_client_that_never_reads_holds_nothing_once_its_session_is_gone() {
    let run = run("yes & sleep 0.5; exit", false).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    run.sessions
        .remove(&run.id)
        .await
        .expect("it was waited for");
    let pump = Arc::downgrade(&run.sessions);
    drop(run);
    for _ in 0..200 {
        if pump.strong_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the pump still runs");
}
