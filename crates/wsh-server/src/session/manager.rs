//! Session lifecycle management.
//!
//! Tracks all active sessions, handles creation, attachment, detachment,
//! and garbage collection of expired/idle sessions.

use super::access::{self, Access, Basis, Caller, Invitation, Principal, Proof};
use super::input::{Input, InputChannel};
use super::output_queue::{
    AttachmentQueue, Rest, MAX_LAGGING, MAX_LAGGING_TOTAL, MAX_LAST_OF_THE_FIRST,
    MAX_WAITING_BESIDE_OTHERS, MAX_WAITING_BYTES,
};
use super::pipes::{PipeHandle, SessionIo, TOO_MUCH_INPUT};
use super::pty::PtyHandle;
use super::recording::{RecordingEvent, SessionRecorder};
use super::ring_buffer::RingBuffer;
use super::signals;
use crate::auth::permissions::{KeyPermissions, KeyRequest};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use wsh_core::messages::*;
use wsh_core::{WshError, WshResult};

/// Default ring buffer size for replay (256 KiB).
const DEFAULT_RING_BUFFER_SIZE: usize = 256 * 1024;

/// Replay is sent in chunks of at most this many bytes.
const REPLAY_CHUNK_BYTES: usize = 16 * 1024;

/// How often a wait for an attachment looks at who is attached.
const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_millis(200);

/// Writers whose input count a session remembers; beyond it the longest
/// unused one without an attachment is forgotten (its resume then says so).
const MAX_WRITERS: usize = 64;

/// Most clients attached to one session, and how many places beside these are kept for its owner, who might be shut out by others.
const MAX_ATTACHMENTS: usize = 64;
const MORE_FOR_THE_OWNER: usize = 8;

/// The total of what waits is looked at once this much more was queued, not at every piece.
const COUNT_AGAIN: usize = 1024 * 1024;

/// Longest `writer_id` accepted.
const MAX_WRITER_ID_CHARS: usize = 64;

/// One connection's attachment to a session.
///
/// Everything destined for that connection about this session (the reply to
/// the Open/Attach/Resume, replayed output, live output, Presence, Exit and
/// Close) goes through `tx`, one ordered queue, so a replay is never overtaken
/// by live output. A task per attachment forwards the queue to the
/// connection's own sender; when that connection goes away the queue closes
/// and the next push prunes the attachment.
#[derive(Debug, Clone)]
pub struct Attachment {
    /// Connection id (`None` only for a connection that never registered one).
    pub conn_id: Option<u64>,
    /// Channel assigned on that connection.
    pub channel_id: u32,
    /// `"control"` or `"readonly"`.
    pub mode: String,
    /// What its client calls itself. Who it is: `identity`.
    pub username: String,
    /// The key of its login, or the user of a password login (see `access::identity`).
    pub identity: String,
    /// The grant or invitation it rests on: it ends with that.
    pub basis: Option<Basis>,
    pub tx: AttachmentQueue,
    /// While it is attached its input counts for its connection (see `InputMeter::channel`).
    pub input: Option<Arc<InputChannel>>,
    /// The input count of this attachment's writer (set by the manager, wsh
    /// #384); `None` for a client that named none.
    pub input_count: Option<Arc<AtomicU64>>,
}

/// One source of input to a session (wsh #384). It outlives its connections:
/// a client that comes back names it, and learns from `count` which of its
/// input reached the process.
#[derive(Debug)]
pub struct InputWriter {
    identity: String,
    id: String,
    /// Input bytes passed to the process: `AttachmentInfo.input_seq`.
    count: Arc<AtomicU64>,
}

/// What an Attach/Resume found.
#[derive(Debug)]
pub enum AttachError {
    /// No such session.
    NotFound,
    /// `last_seq` is older than the retained output or newer than produced.
    Gap(String),
    /// As many are attached as may be.
    Full(String),
    /// The caller may not.
    Refused,
    /// The invitation was used, taken back, or is too old.
    Invitation,
}

/// Metadata about a single session.
pub struct Session {
    /// Unique session identifier.
    pub id: String,
    /// Human-readable session name.
    pub name: Option<String>,
    /// Username that owns this session.
    pub username: String,
    /// Key fingerprint used to authenticate.
    pub fingerprint: String,
    /// Permissions granted to this session.
    pub permissions: KeyPermissions,
    /// Who else may do what (`SessionGrant`).
    pub grants: HashMap<Principal, Access>,
    /// By token.
    pub invitations: HashMap<String, Invitation>,
    /// The kind of channel that opened it: a restart needs the same permission.
    pub kind: ChannelKind,
    /// The variables that the program got.
    pub env: Option<HashMap<String, String>>,
    /// Which program runs in it: a restart starts the next one. What comes from an earlier one is ignored.
    pub program: u64,
    /// What runs the process: a PTY, or plain pipes for `stdio: "pipes"` exec.
    pub io: SessionIo,
    /// Pipes sessions only: (opener's channel id, channel id carrying stderr).
    pub stderr_route: Option<(u32, u32)>,
    /// Ring buffer for output replay on reattach.
    pub ring_buffer: RingBuffer,
    /// Session recorder (writes to disk).
    pub recorder: Option<SessionRecorder>,
    /// When the session was created.
    pub created_at: Instant,
    /// Last activity timestamp (for idle timeout).
    pub last_activity: Instant,
    /// Connections attached to this session (the opener included). Output is
    /// fanned out to all of them; the session keeps running, and keeps
    /// filling `ring_buffer`, with none.
    pub attachments: Vec<Attachment>,
    /// Who has typed into this session, the longest unused first.
    pub writers: Vec<InputWriter>,
    /// Set once the process has ended while nobody was attached: the record
    /// lingers so a later Attach/Resume still hears the replay and the exit.
    pub exit_code: Option<i32>,
    /// Session TTL in seconds.
    pub ttl_secs: u64,
    /// Idle timeout in seconds.
    pub idle_timeout_secs: u64,
}

impl Session {
    /// Who it belongs to (see `access::identity`).
    pub fn identity(&self) -> String {
        access::identity(&self.username, &self.fingerprint)
    }
}

/// What became of a change to who may use a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Done,
    /// There was nothing to take back.
    Nothing,
    /// The caller may not.
    Refused,
}

/// What a restart starts.
#[derive(Debug)]
pub struct RestartPlan {
    pub command: Option<String>,
    pub size: (u16, u16),
    pub env: Option<HashMap<String, String>>,
}

/// Information returned when listing sessions.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub name: Option<String>,
    pub username: String,
    pub fingerprint_short: String,
    pub created_at_secs: u64,
    pub idle_secs: u64,
    pub attached_count: u32,
}

/// Manages all active sessions.
pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<String, Session>>>,
    max_sessions: usize,
    default_ttl: u64,
    default_idle_timeout: u64,
    /// Clients that still read output of sessions that are over.
    rests: Mutex<Vec<Rest>>,
    /// Queued since the total was last looked at.
    since_counted: AtomicUsize,
}

impl SessionManager {
    /// Create a new session manager.
    pub fn new(max_sessions: usize, default_ttl: u64, default_idle_timeout: u64) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            max_sessions,
            default_ttl,
            default_idle_timeout,
            rests: Mutex::default(),
            since_counted: AtomicUsize::new(0),
        }
    }

    /// Create a new session with a PTY.
    pub async fn create(
        &self,
        username: String,
        fingerprint: String,
        permissions: KeyPermissions,
        command: Option<&str>,
        cols: u16,
        rows: u16,
        env: Option<&std::collections::HashMap<String, String>>,
        recording_dir: Option<&std::path::Path>,
        pipes: bool,
    ) -> WshResult<String> {
        // Pre-check with read lock (fast rejection for common case)
        {
            let sessions = self.sessions.read().await;
            if sessions.len() >= self.max_sessions {
                return Err(WshError::Other(format!(
                    "max sessions ({}) reached",
                    self.max_sessions
                )));
            }
        }

        // Spawn PTY and prepare session (outside lock)
        let session_id = generate_session_id();
        let io = if pipes {
            SessionIo::Pipes(PipeHandle::spawn(command, env)?)
        } else {
            SessionIo::Pty(PtyHandle::spawn(command, cols, rows, env)?)
        };

        let recorder = if let Some(dir) = recording_dir {
            let path = dir.join(format!("{session_id}.jsonl"));
            let recorder = SessionRecorder::new(path);
            let cmd_str = command.unwrap_or("(default shell)").to_string();
            recorder
                .record(RecordingEvent::Start { command: cmd_str })
                .await;
            Some(recorder)
        } else {
            None
        };

        let now = Instant::now();
        let session = Session {
            id: session_id.clone(),
            name: None,
            username,
            fingerprint,
            permissions,
            grants: HashMap::new(),
            invitations: HashMap::new(),
            kind: ChannelKind::Pty,
            env: env.cloned(),
            program: 0,
            io,
            stderr_route: None,
            ring_buffer: RingBuffer::new(DEFAULT_RING_BUFFER_SIZE),
            recorder,
            created_at: now,
            last_activity: now,
            attachments: Vec::new(),
            writers: Vec::new(),
            exit_code: None,
            ttl_secs: self.default_ttl,
            idle_timeout_secs: self.default_idle_timeout,
        };

        // Re-check under write lock to prevent TOCTOU race
        let mut sessions = self.sessions.write().await;
        if sessions.len() >= self.max_sessions {
            // Another concurrent create slipped in between our read and write
            return Err(WshError::Other(format!(
                "max sessions ({}) reached",
                self.max_sessions
            )));
        }
        info!(session_id = %session_id, "session created");
        sessions.insert(session_id.clone(), session);

        Ok(session_id)
    }

    /// List all active sessions.
    pub async fn list(&self) -> Vec<SessionInfo> {
        let sessions = self.sessions.read().await;
        sessions
            .values()
            .map(|s| {
                let idle = s.last_activity.elapsed().as_secs();
                let created = s.created_at.elapsed().as_secs();
                // Use first 8 chars of fingerprint as short version
                let fp_short = if s.fingerprint.len() >= 8 {
                    s.fingerprint[..8].to_string()
                } else {
                    s.fingerprint.clone()
                };
                SessionInfo {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    username: s.username.clone(),
                    fingerprint_short: fp_short,
                    created_at_secs: created,
                    idle_secs: idle,
                    attached_count: s.attachments.len() as u32,
                }
            })
            .collect()
    }

    /// Register the attachment of the connection that just opened `session_id`.
    ///
    /// Call before the output pump starts so the opener sees the output from
    /// byte 0. `writer_id` is the client's `Open.writer_id`.
    pub async fn add_attachment(
        &self,
        session_id: &str,
        mut att: Attachment,
        writer_id: Option<&str>,
    ) -> WshResult<()> {
        let mut sessions = self.sessions.write().await;
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        take_writer(session, &mut att, writer_id);
        session.attachments.push(att);
        session.last_activity = Instant::now();
        Ok(())
    }

    /// What `caller` may do with a session: see `access`. An attachment that its connection holds counts.
    pub async fn access(&self, session_id: &str, caller: &Caller) -> Option<Access> {
        let sessions = self.sessions.read().await;
        access::decide_attached(sessions.get(session_id)?, caller)
    }

    /// The sessions `caller` may at least read, for a list.
    pub async fn list_for(&self, caller: &Caller) -> Vec<SessionInfo> {
        let mut all = self.list().await;
        let sessions = self.sessions.read().await;
        all.retain(|info| {
            let session = sessions.get(&info.id);
            session.is_some_and(|s| access::decide_attached(s, caller).is_some())
        });
        all
    }

    /// Give `principal` this access to a session, or take it back (`None`), as `caller`. Attachments that rest on it follow at
    /// once.
    pub async fn grant(
        &self,
        session_id: &str,
        caller: &Caller,
        principal: &Principal,
        access: Option<Access>,
    ) -> Change {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return Change::Refused;
        };
        if access::decide_attached(session, caller) != Some(Access::Own) {
            return Change::Refused;
        }
        match access {
            Some(access) => {
                session.grants.insert(principal.clone(), access);
            }
            None => {
                if session.grants.remove(principal).is_none() {
                    return Change::Nothing;
                }
            }
        }
        limit_attachments(session, &Basis::Grant(principal.clone()), access);
        Change::Done
    }

    /// Keep an invitation of `caller` to a session. Returns whether the caller may invite.
    pub async fn invite(
        &self,
        session_id: &str,
        caller: &Caller,
        token: &str,
        invitation: Invitation,
    ) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return false;
        };
        if access::decide_attached(session, caller) != Some(Access::Own) {
            return false;
        }
        session.invitations.insert(token.to_string(), invitation);
        true
    }

    /// The session that an invitation is to. Whether it still counts: `attach_with_replay`, which uses it up.
    pub async fn invited_to(&self, token: &str) -> Option<String> {
        let sessions = self.sessions.read().await;
        let session = sessions
            .values()
            .find(|s| s.invitations.contains_key(token));
        session.map(|s| s.id.clone())
    }

    /// Take an invitation back, as `caller`: who came with it leaves, and nobody comes with it any more.
    pub async fn take_invitation_back(&self, token: &str, caller: &Caller) -> Change {
        let mut sessions = self.sessions.write().await;
        let its = |s: &&mut Session| s.invitations.contains_key(token);
        let Some(session) = sessions.values_mut().find(its) else {
            return Change::Nothing;
        };
        if access::decide_attached(session, caller) != Some(Access::Own) {
            return Change::Refused;
        }
        session.invitations.remove(token);
        limit_attachments(session, &Basis::Guest(token.to_string()), None);
        Change::Done
    }

    /// Whether this channel is attached to the session.
    pub async fn is_attached(&self, session_id: &str, channel_id: u32) -> bool {
        let sessions = self.sessions.read().await;
        let session = sessions.get(session_id);
        session.is_some_and(|s| s.attachments.iter().any(|a| a.channel_id == channel_id))
    }

    /// What a restart of the session would start for `caller`, who asked for `command`: what its key may open, and the command
    /// its key is tied to instead of the one it named.
    pub async fn plan_restart(
        &self,
        session_id: &str,
        caller: &Caller,
        command: Option<&str>,
    ) -> WshResult<RestartPlan> {
        let sessions = self.sessions.read().await;
        let session = sessions
            .get(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        may_restart(session, caller)?;
        let size = session.io.as_pty().map_or((80, 24), PtyHandle::size);
        let forced = caller.permissions.forced_command.clone();
        Ok(RestartPlan {
            command: forced.or_else(|| command.map(str::to_string)),
            size,
            env: session.env.clone(),
        })
    }

    /// Put `new` in the place of the program, if `caller` may (still) do that. Returns the old one, which the caller ends, and the
    /// number of the new one; `new` comes back if it may not.
    pub async fn replace_program(
        &self,
        session_id: &str,
        caller: &Caller,
        new: PtyHandle,
    ) -> Result<(SessionIo, u64), (PtyHandle, WshError)> {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return Err((new, WshError::SessionNotFound(session_id.to_string())));
        };
        if let Err(e) = may_restart(session, caller) {
            return Err((new, e));
        }
        session.program += 1;
        session.last_activity = Instant::now();
        let old = std::mem::replace(&mut session.io, SessionIo::Pty(new));
        Ok((old, session.program))
    }

    /// Attach (`from: None`, the retained output) or resume (`from: Some(last_seq)`,
    /// only the bytes after it) a connection to a session.
    ///
    /// Queues, in order, on `tx`: the Presence that answers the request (the
    /// caller's own entry carries the assigned `channel_id` and the `seq` of the
    /// first byte that will arrive on it), the replay as `SessionData`, and
    /// then either the exit (if the process already ended) or nothing more
    /// until live output; the attachment is registered in the same critical
    /// section, so no live byte can slip between the replay and the stream.
    ///
    /// `seq` is the cumulative number of session output bytes (spec
    /// `Resume.last_seq`): a `last_seq` older than the ring still holds, or
    /// newer than the session produced, is refused with a `Gap` naming it.
    ///
    /// `access::decide` says whether `caller` may, and whether only to read: `att.mode` is what it asked for, and the Presence says
    /// what it got.
    ///
    /// `writer_id` names the writer the attachment types for (wsh #384). If
    /// the session knows it, its earlier attachment is removed (and told
    /// `Close`) in the same critical section that reads its count, so the
    /// `input_seq` in the Presence is final: see `write_input`.
    pub async fn attach_with_replay(
        &self,
        session_id: &str,
        caller: &Caller,
        proof: Proof<'_>,
        mut att: Attachment,
        from: Option<u64>,
        writer_id: Option<&str>,
    ) -> Result<u64, AttachError> {
        let mut sessions = self.sessions.write().await;
        let session = sessions.get_mut(session_id).ok_or(AttachError::NotFound)?;
        let mut allowed = access::decide(session, caller, proof).ok_or(AttachError::Refused);
        if let Proof::Guest(token) = proof {
            // Who comes with an invitation has what that gives, also if they have more without it, and leaves with it.
            let open = session.invitations.get(token).filter(|i| i.is_open());
            let invitation = open.ok_or(AttachError::Invitation)?;
            if let Ok(allowed) = &mut allowed {
                if !invitation.control {
                    allowed.access = Access::View;
                }
                allowed.basis = Some(Basis::Guest(token.to_string()));
            }
        }
        let allowed = allowed?;
        if allowed.access < Access::Control {
            att.mode = Access::View.mode().to_string();
        }
        att.identity = caller.identity();
        att.basis = allowed.basis;
        let start = session.ring_buffer.start_seq();
        let end = session.ring_buffer.total_written();
        let from = match from {
            None => start,
            Some(last) if last > end => {
                return Err(AttachError::Gap(format!(
                    "last_seq {last} is ahead of the session (it has produced {end} bytes)"
                )))
            }
            Some(last) if last < start => {
                return Err(AttachError::Gap(format!(
                    "output gap: this session's retained output starts at seq {start} but last_seq is {last}; attach for the retained output instead"
                )))
            }
            Some(last) => last,
        };

        if let Some(most) = most_attached(session, &att, writer_id) {
            return Err(AttachError::Full(format!(
                "too many clients are attached to this session ({most})"
            )));
        }
        if let Proof::Guest(token) = proof {
            if let Some(invitation) = session.invitations.get_mut(token) {
                invitation.used = true;
            }
        }

        let input_seq = take_writer(session, &mut att, writer_id);
        let mut roster = vec![AttachmentInfo {
            session_id: session_id.to_string(),
            mode: att.mode.clone(),
            username: Some(att.username.clone()),
            channel_id: Some(att.channel_id),
            seq: Some(from),
            input_seq,
        }];
        roster.extend(session.attachments.iter().map(roster_entry(session_id)));
        let _ = att.tx.send(Envelope {
            msg_type: MsgType::Presence,
            payload: Payload::Presence(PresencePayload {
                attachments: roster,
            }),
        });
        for chunk in session
            .ring_buffer
            .read_from(from)
            .chunks(REPLAY_CHUNK_BYTES)
        {
            let _ = att.tx.send(session_data(att.channel_id, chunk));
        }
        session.last_activity = Instant::now();

        if let Some(code) = session.exit_code {
            // The process ended while nobody was attached: this is the
            // exit they missed, after which the record has served its purpose.
            let _ = att.tx.send(exit_envelope(att.channel_id, code));
            let _ = att.tx.send(close_envelope(att.channel_id));
            self.count_rests([&att], (att.mode == "control").then_some(&att));
            sessions.remove(session_id);
            self.keep_to_the_total(&mut sessions);
            return Ok(from);
        }

        session.attachments.push(att);
        broadcast_presence(session, session_id, Some(session.attachments.len() - 1));
        info!(
            session_id,
            attached = session.attachments.len(),
            from,
            "client attached"
        );
        self.keep_to_the_total(&mut sessions);
        Ok(from)
    }

    /// Whether `conn_id`'s channel controls the session, and so may signal its
    /// process (a read-only attachment may not, and neither may a connection
    /// that is not attached at all). Input goes through `write_input`, which
    /// checks the same thing itself.
    pub async fn may_write(&self, session_id: &str, conn_id: Option<u64>, channel_id: u32) -> bool {
        let sessions = self.sessions.read().await;
        sessions.get(session_id).is_some_and(|s| {
            s.attachments
                .iter()
                .any(|a| a.conn_id == conn_id && a.channel_id == channel_id && a.mode == "control")
        })
    }

    /// Input from `conn_id`'s channel, passed to the process and counted for
    /// the attachment's writer. Returns `Ok(false)`, writing nothing, if that
    /// channel may not write: a read-only attachment, or a connection that is
    /// not (or no longer) attached.
    ///
    /// The check, the count and the write happen under one lock: a Resume
    /// (which takes it exclusively) sees either all of them or none, so no
    /// input can slip in after it has read the count. A failed write is
    /// counted too: the count is a position in what the client sent. (Not one
    /// that was refused because too much waits: the caller ends the connection
    /// then, and the client may send that input again.) Nothing here waits for
    /// the process: its input is queued.
    pub async fn write_input(
        &self,
        session_id: &str,
        conn_id: Option<u64>,
        channel_id: u32,
        input: Input,
    ) -> WshResult<bool> {
        let sessions = self.sessions.read().await;
        let Some(session) = sessions.get(session_id) else {
            return Ok(false);
        };
        let Some(att) = session
            .attachments
            .iter()
            .find(|a| a.conn_id == conn_id && a.channel_id == channel_id && a.mode == "control")
        else {
            return Ok(false);
        };
        let len = input.data.len() as u64;
        let written = session.io.write_input(input);
        let refused = matches!(&written, Err(WshError::Other(why)) if why == TOO_MUCH_INPUT);
        if let Some(count) = att.input_count.as_ref().filter(|_| !refused) {
            count.fetch_add(len, Ordering::Relaxed);
        }
        written.map(|()| true)
    }

    /// A new terminal size from `conn_id`'s channel: the program gets SIGWINCH. The last size that an attachment which may type
    /// asked for is the one that counts, for everybody attached; one from a read-only attachment changes nothing. A 0 keeps
    /// what it was, and a session on plain pipes has no terminal.
    pub async fn resize(
        &self,
        session_id: &str,
        conn_id: Option<u64>,
        channel_id: u32,
        cols: u16,
        rows: u16,
    ) {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return;
        };
        let may = session
            .attachments
            .iter()
            .any(|a| a.conn_id == conn_id && a.channel_id == channel_id && a.mode == "control");
        if !may {
            return;
        }
        session.last_activity = Instant::now();
        let SessionIo::Pty(pty) = &mut session.io else {
            return;
        };
        let (old_cols, old_rows) = pty.size();
        let or = |new: u16, old: u16| if new == 0 { old } else { new };
        if let Err(e) = pty.resize(or(cols, old_cols), or(rows, old_rows)) {
            debug!(session_id, error = %e, "resize");
        }
    }

    /// Remove one channel's attachment (the client closed it). The session
    /// itself keeps running.
    pub async fn detach_channel(
        &self,
        session_id: &str,
        conn_id: Option<u64>,
        channel_id: u32,
    ) -> WshResult<()> {
        let mut sessions = self.sessions.write().await;
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        detach(session, |a| {
            a.conn_id == conn_id && a.channel_id == channel_id
        });
        session.last_activity = Instant::now();
        broadcast_presence(session, session_id, None);
        info!(
            session_id,
            attached = session.attachments.len(),
            "client detached"
        );
        Ok(())
    }

    /// Remove every attachment `conn_id` holds on `session_id` (a client's
    /// `Detach`). Returns how many it held; the session keeps running.
    pub async fn detach_session(&self, session_id: &str, conn_id: Option<u64>) -> WshResult<usize> {
        let mut sessions = self.sessions.write().await;
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        let before = session.attachments.len();
        detach(session, |a| a.conn_id == conn_id);
        let held = before - session.attachments.len();
        session.last_activity = Instant::now();
        if held > 0 {
            broadcast_presence(session, session_id, None);
        }
        Ok(held)
    }

    /// A connection went away: it no longer holds any attachment. Sessions
    /// it was attached to keep running and keep filling their ring buffers.
    pub async fn detach_connection(&self, conn_id: u64) {
        let mut sessions = self.sessions.write().await;
        for (id, session) in sessions.iter_mut() {
            let before = session.attachments.len();
            detach(session, |a| a.conn_id == Some(conn_id));
            if session.attachments.len() != before {
                session.last_activity = Instant::now();
                broadcast_presence(session, id, None);
                debug!(session_id = %id, conn_id, "connection dropped; session detached");
            }
        }
    }

    /// Output from the process: retained in the ring buffer (which defines
    /// `seq`) and delivered to every attached channel. Returns `false` once
    /// the session no longer exists.
    ///
    /// Returns only when the one who sets the pace (see `pace_setter`) has
    /// room for more, so that the process waits for a client that does not
    /// read, as with ssh, and what waits here is bounded.
    pub async fn push_output(&self, session_id: &str, data: &[u8]) -> bool {
        self.push_output_of(session_id, 0, data).await
    }

    /// As `push_output`, from the `program`th program of the session. `false` too once another one has taken its place.
    pub async fn push_output_of(&self, session_id: &str, program: u64, data: &[u8]) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions
            .get_mut(session_id)
            .filter(|s| s.program == program)
        else {
            return false;
        };
        session.last_activity = Instant::now();
        session.ring_buffer.write(data);
        // A closed queue means that connection is gone: prune it.
        session
            .attachments
            .retain(|a| a.tx.send(session_data(a.channel_id, data)).is_ok());
        let queued = data.len() * session.attachments.len();
        self.keep_in_bounds(&mut sessions, session_id, queued);
        drop(sessions);
        self.wait_for_room(session_id).await
    }

    /// Wait until the one who sets the pace is not behind. That can become
    /// another one meanwhile, or nobody. Returns `false` once the session no
    /// longer exists.
    async fn wait_for_room(&self, session_id: &str) -> bool {
        let mut waited: Option<AttachmentQueue> = None;
        loop {
            let limit;
            let queue = {
                let sessions = self.sessions.read().await;
                let Some(session) = sessions.get(session_id) else {
                    return false;
                };
                limit = limit_of(session);
                match pace_setter(session) {
                    Some(a) => a.tx.clone(),
                    None => return true,
                }
            };
            let goes_on = match &waited {
                Some(w) if w.is_same(&queue) => queue.has_room(limit),
                _ => !queue.is_behind(limit),
            };
            if goes_on {
                return true;
            }
            tokio::select! {
                () = queue.room(limit) => {}
                // Who is attached is looked at again now and then.
                () = tokio::time::sleep(LOOK_AGAIN) => {}
            }
            waited = Some(queue);
        }
    }

    /// Nobody waits for those who do not set the pace. Of session `id`, those
    /// who are too far behind are cut off. `queued` more bytes wait now.
    fn keep_in_bounds(&self, sessions: &mut HashMap<String, Session>, id: &str, queued: usize) {
        let Some(session) = sessions.get_mut(id) else {
            return;
        };
        let too_far = |a: &Attachment| a.tx.waiting() > MAX_LAGGING;
        if session.attachments.iter().any(too_far) {
            let too_far: Vec<_> = lagging(session)
                .filter(|a| too_far(a))
                .map(|a| a.tx.clone())
                .collect();
            for queue in &too_far {
                cut_off(session, queue);
            }
            if !too_far.is_empty() {
                broadcast_presence(session, id, None);
            }
        }
        if self.since_counted.fetch_add(queued, Ordering::Relaxed) + queued >= COUNT_AGAIN {
            self.keep_to_the_total(sessions);
        }
    }

    /// The session of these is over: what they still have to read stays in the total. `first` was waited for until now.
    fn count_rests<'a>(
        &self,
        attachments: impl IntoIterator<Item = &'a Attachment>,
        first: Option<&Attachment>,
    ) {
        let mut rests = self.rests.lock().unwrap_or_else(PoisonError::into_inner);
        rests.retain(|r| r.waiting() > 0);
        let new = attachments.into_iter().map(|a| {
            let set_the_pace = first.is_some_and(|f| f.tx.is_same(&a.tx));
            a.tx.rest(a.identity.clone(), set_the_pace)
        });
        rests.extend(new.filter(|r| r.waiting() > 0));
    }

    /// While too much waits for all on the server, cut off a client of the user
    /// for whom the most waits: the one furthest behind, wherever it is.
    fn keep_to_the_total(&self, sessions: &mut HashMap<String, Session>) {
        self.since_counted.store(0, Ordering::Relaxed);
        let mut rests = self.rests.lock().unwrap_or_else(PoisonError::into_inner);
        rests.retain(|r| r.waiting() > 0);
        let mut total: usize = rests.iter().map(Rest::waiting).sum();
        total += sessions
            .values()
            .flat_map(behind)
            .map(|(n, _)| n)
            .sum::<usize>();
        if total <= MAX_LAGGING_TOTAL {
            return;
        }
        enum Who {
            Live(String, AttachmentQueue),
            Over(usize),
        }
        // What waits for each user, and for which clients. In each list the furthest behind is last.
        let mut users: HashMap<String, (usize, Vec<(usize, Who)>)> = HashMap::new();
        let mut last = Vec::new();
        for (at, rest) in rests.iter().enumerate() {
            let n = rest.waiting();
            if rest.goes_last(n) {
                last.push((n, Who::Over(at)));
            } else {
                let user = users.entry(rest.user.clone()).or_default();
                user.0 += n;
                user.1.push((n, Who::Over(at)));
            }
        }
        for (id, session) in sessions.iter() {
            for (n, a) in behind(session) {
                let user = users.entry(a.identity.clone()).or_default();
                user.0 += n;
                user.1.push((n, Who::Live(id.clone(), a.tx.clone())));
            }
        }
        for clients in users.values_mut().map(|u| &mut u.1).chain([&mut last]) {
            clients.sort_by_key(|(n, _)| *n);
        }
        let mut left = HashSet::new();
        let mut gone = HashSet::new();
        while total > MAX_LAGGING_TOTAL {
            let with_clients = users.values_mut().filter(|u| !u.1.is_empty());
            let next = match with_clients.max_by_key(|u| u.0) {
                Some((sum, clients)) => clients.pop().inspect(|(n, _)| *sum -= n),
                None => last.pop(),
            };
            let Some((n, who)) = next else { break };
            total = total.saturating_sub(n);
            match who {
                Who::Over(at) => {
                    rests[at].cut(why_cut_off("a session that is over", n));
                    gone.insert(at);
                }
                Who::Live(id, queue) => {
                    if let Some(session) = sessions.get_mut(&id) {
                        cut_off(session, &queue);
                        left.insert(id);
                    }
                }
            }
        }
        let mut at = 0..;
        rests.retain(|_| at.next().is_some_and(|at| !gone.contains(&at)));
        for id in left {
            broadcast_presence(&sessions[&id], &id, None);
        }
    }

    /// stderr of a pipes session: delivered only to the opener's connection,
    /// on the stderr channel, and not retained for replay. Returns `false`
    /// once the session no longer exists.
    pub async fn push_stderr(&self, session_id: &str, data: &[u8]) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return false;
        };
        session.last_activity = Instant::now();
        if let Some((opener, stderr_channel)) = session.stderr_route {
            for a in session
                .attachments
                .iter()
                .filter(|a| a.channel_id == opener)
            {
                let _ = a.tx.send(session_data(stderr_channel, data));
            }
        }
        self.keep_in_bounds(&mut sessions, session_id, data.len());
        drop(sessions);
        self.wait_for_room(session_id).await
    }

    /// The process ended. Everyone attached hears Exit + Close and the record
    /// is dropped; if nobody is attached it lingers (with the exit code) so a
    /// later Attach/Resume can still replay the output and report the exit.
    pub async fn finish(&self, session_id: &str, code: i32) {
        self.finish_of(session_id, 0, code).await;
    }

    /// As `finish`, of the `program`th program of the session: nothing ends if another one has taken its place.
    pub async fn finish_of(&self, session_id: &str, program: u64, code: i32) {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions
            .get_mut(session_id)
            .filter(|s| s.program == program)
        else {
            return;
        };
        session.last_activity = Instant::now();
        let mut heard = false;
        for a in &session.attachments {
            heard |= a.tx.send(exit_envelope(a.channel_id, code)).is_ok();
            let _ = a.tx.send(close_envelope(a.channel_id));
        }
        let first = pace_setter(session).cloned();
        self.count_rests(session.attachments.drain(..).as_slice(), first.as_ref());
        if heard {
            sessions.remove(session_id);
        } else {
            session.exit_code = Some(code);
        }
        self.keep_to_the_total(&mut sessions);
    }

    /// Touch a session's activity timestamp.
    pub async fn touch(&self, session_id: &str) {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.get_mut(session_id) {
            session.last_activity = Instant::now();
        }
    }

    /// Rename a session.
    pub async fn rename(&self, session_id: &str, name: String) -> WshResult<()> {
        let mut sessions = self.sessions.write().await;
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        session.name = Some(name);
        Ok(())
    }

    /// Remove a session (called after process exits or forced cleanup).
    pub async fn remove(&self, session_id: &str) -> WshResult<()> {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.remove(session_id) {
            self.count_rests(&session.attachments, pace_setter(&session));
            self.keep_to_the_total(&mut sessions);
            info!(session_id, "session removed");
            Ok(())
        } else {
            Err(WshError::SessionNotFound(session_id.to_string()))
        }
    }

    /// Access a session mutably via a callback (holds write lock).
    pub async fn with_session_mut<F, R>(&self, session_id: &str, f: F) -> WshResult<R>
    where
        F: FnOnce(&mut Session) -> WshResult<R>,
    {
        let mut sessions = self.sessions.write().await;
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        f(session)
    }

    /// Access a session immutably via a callback (holds read lock).
    pub async fn with_session<F, R>(&self, session_id: &str, f: F) -> WshResult<R>
    where
        F: FnOnce(&Session) -> WshResult<R>,
    {
        let sessions = self.sessions.read().await;
        let session = sessions
            .get(session_id)
            .ok_or_else(|| WshError::SessionNotFound(session_id.to_string()))?;
        f(session)
    }

    /// The server ends: every program gets its hangup. Returns when all have ended.
    pub async fn hang_up(&self) {
        let programs: Vec<i32> = {
            let sessions = self.sessions.read().await;
            sessions.values().filter_map(|s| s.io.hang_up()).collect()
        };
        while programs.iter().any(|pid| signals::is_running(*pid)) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Garbage-collect expired and idle sessions.
    ///
    /// Returns the IDs of sessions that were removed.
    pub async fn gc(&self) -> Vec<String> {
        let mut sessions = self.sessions.write().await;
        let mut removed = Vec::new();

        sessions.retain(|id, session| {
            let age = session.created_at.elapsed().as_secs();
            let idle = session.last_activity.elapsed().as_secs();

            // TTL exceeded
            if age > session.ttl_secs {
                warn!(session_id = %id, age_secs = age, "session expired (TTL)");
                self.count_rests(&session.attachments, pace_setter(session));
                removed.push(id.clone());
                return false;
            }

            // Idle timeout (only if no one is attached)
            if session.attachments.is_empty() && idle > session.idle_timeout_secs {
                warn!(session_id = %id, idle_secs = idle, "session expired (idle)");
                removed.push(id.clone());
                return false;
            }

            // One that was used stays: it can be taken back.
            session.invitations.retain(|_, i| i.used || i.is_open());
            true
        });

        if !removed.is_empty() {
            self.keep_to_the_total(&mut sessions);
            debug!(count = removed.len(), "GC removed sessions");
        }

        removed
    }

    /// Get the number of active sessions.
    pub async fn count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Count active sessions for a specific key fingerprint.
    pub async fn count_for_fingerprint(&self, fingerprint: &str) -> usize {
        self.sessions
            .read()
            .await
            .values()
            .filter(|s| s.fingerprint == fingerprint && s.exit_code.is_none())
            .count()
    }

    /// Get the default idle timeout in seconds.
    pub async fn idle_timeout(&self) -> u64 {
        self.default_idle_timeout
    }
}

/// Generate a random session ID (hex-encoded, 16 bytes = 32 hex chars).
fn generate_session_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: Vec<u8> = (0..16).map(|_| rng.gen()).collect();
    hex::encode(bytes)
}

fn roster_entry(session_id: &str) -> impl Fn(&Attachment) -> AttachmentInfo + '_ {
    move |a| AttachmentInfo {
        session_id: session_id.to_string(),
        mode: a.mode.clone(),
        username: Some(a.username.clone()),
        channel_id: None,
        seq: None,
        input_seq: None,
    }
}

/// Whom the process waits for: a client that reads slowly slows the process
/// down, as a terminal does. That is one who controls the session: of the user
/// it belongs to, or, when none of these is attached, of another one. Among
/// several it is the one who came first; but one that takes nothing at all for
/// a while (its machine sleeps) is passed over until it has caught up. Nobody
/// is waited for when only viewers are attached.
fn pace_setter(session: &Session) -> Option<&Attachment> {
    let limit = limit_of(session);
    let all = session.attachments.iter();
    let controls = all.filter(|a| a.mode == "control" && !a.tx.is_closed());
    let (owners, guests): (Vec<_>, Vec<_>) =
        controls.partition(|a| a.identity == session.identity());
    let ranked = if owners.is_empty() { guests } else { owners };
    let awake = ranked.iter().find(|a| !a.tx.is_passed_over(limit));
    awake.or(ranked.first()).copied()
}

/// Everybody else.
fn lagging(session: &Session) -> impl Iterator<Item = &Attachment> {
    let first = pace_setter(session).map(|a| a.tx.clone());
    let all = session.attachments.iter();
    all.filter(move |a| !first.as_ref().is_some_and(|f| a.tx.is_same(f)))
}

/// How much of the server's total waits for each: everything, but for the one who sets the pace only what is past its limit. (It can have
/// that when the turn came to it while it was behind.)
fn behind(session: &Session) -> impl Iterator<Item = (usize, &Attachment)> {
    let first = pace_setter(session).map(|a| a.tx.clone());
    let all = session.attachments.iter().map(move |a| {
        let sets_the_pace = first.as_ref().is_some_and(|f| a.tx.is_same(f));
        let its_own = if sets_the_pace {
            MAX_LAST_OF_THE_FIRST
        } else {
            0
        };
        (a.tx.waiting().saturating_sub(its_own), a)
    });
    all.filter(|(n, _)| *n > 0)
}

/// How many are attached, if `att` may not join them.
fn most_attached(
    session: &mut Session,
    att: &Attachment,
    writer_id: Option<&str>,
) -> Option<usize> {
    session.attachments.retain(|a| !a.tx.is_closed());
    // The last of the owner's places is for a client that may type.
    let more = match (att.identity == session.identity(), att.mode.as_str()) {
        (true, "control") => MORE_FOR_THE_OWNER,
        (true, _) => MORE_FOR_THE_OWNER - 1,
        (false, _) => 0,
    };
    let most = MAX_ATTACHMENTS + more;
    let is_its = |w: &&InputWriter| Some(w.id.as_str()) == writer_id && w.identity == att.identity;
    let comes_back = att.mode == "control"
        && session.writers.iter().find(is_its).is_some_and(|w| {
            let mut all = session.attachments.iter();
            all.any(|a| {
                a.input_count
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, &w.count))
            })
        });
    (session.attachments.len() >= most && !comes_back).then_some(session.attachments.len())
}

fn why_cut_off(what: &str, behind: usize) -> String {
    let mib = behind / (1024 * 1024);
    format!("detached from {what}: {mib} MiB of its output waited for this client, which did not keep up")
}

/// The caller tells the others.
fn cut_off(session: &mut Session, queue: &AttachmentQueue) {
    let mut all = session.attachments.iter();
    let Some(at) = all.position(|a| a.tx.is_same(queue)) else {
        return;
    };
    let a = session.attachments.remove(at);
    let (id, behind) = (session.id.clone(), a.tx.waiting());
    let _ = a.tx.send(close_envelope(a.channel_id));
    a.tx.cut(Some(why_cut_off(&format!("session {id}"), behind)));
    warn!(session_id = %id, conn_id = a.conn_id, behind, "cutting off a client that has not kept up");
}

/// Whether `caller` may start a program in this session: it controls the session, and its key may open such a channel.
fn may_restart(session: &Session, caller: &Caller) -> WshResult<()> {
    if access::decide_attached(session, caller) < Some(Access::Control) {
        return Err(WshError::AuthFailed(
            "not authorized to restart PTY for this session".into(),
        ));
    }
    let request = match session.kind {
        ChannelKind::Exec => KeyRequest::OpenExec,
        _ => KeyRequest::OpenPty,
    };
    if let Err(refusal) = caller.permissions.check(request, 0) {
        return Err(WshError::AuthFailed(refusal.reason));
    }
    if session.io.as_pty().is_none() {
        return Err(WshError::Other(
            "cannot restart a pipes (non-PTY) exec session".into(),
        ));
    }
    if session.exit_code.is_some() {
        return Err(WshError::Other("the session is over".into()));
    }
    Ok(())
}

/// The attachments that rest on `basis` may do no more than `access` from now on.
fn limit_attachments(session: &mut Session, basis: &Basis, access: Option<Access>) {
    let mut changed = false;
    session.attachments.retain_mut(|a| {
        if a.basis.as_ref() != Some(basis) {
            return true;
        }
        match access {
            None => {
                let _ = a.tx.send(close_envelope(a.channel_id));
                a.tx.cut(None);
                changed = true;
                false
            }
            Some(access) => {
                if access < Access::Control && a.mode == "control" {
                    a.mode = access.mode().to_string();
                    changed = true;
                }
                true
            }
        }
    });
    if changed {
        let id = session.id.clone();
        broadcast_presence(session, &id, None);
    }
}

/// Remove the attachments that `leaves` picks. What still waits for them is not sent.
fn detach(session: &mut Session, leaves: impl Fn(&Attachment) -> bool) {
    session.attachments.retain(|a| {
        let leaves = leaves(a);
        if leaves {
            a.tx.cut(None);
        }
        !leaves
    });
}

/// `att` types for writer `id` from now on. If the session knows the writer,
/// the attachment it had is removed and told `Close`, and its count returned.
fn take_writer(session: &mut Session, att: &mut Attachment, id: Option<&str>) -> Option<u64> {
    let id = id.filter(|id| (1..=MAX_WRITER_ID_CHARS).contains(&id.chars().count()))?;
    if att.mode != "control" {
        return None;
    }
    let known = session
        .writers
        .iter()
        .position(|w| w.id == id && w.identity == att.identity)
        .map(|i| session.writers.remove(i));
    let seq = known.as_ref().map(|w| w.count.load(Ordering::Relaxed));
    let writer = known.unwrap_or_else(|| InputWriter {
        identity: att.identity.clone(),
        id: id.to_string(),
        count: Arc::default(),
    });
    let types_for = |a: &Attachment, count: &Arc<AtomicU64>| {
        a.input_count
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, count))
    };
    session.attachments.retain(|a| {
        let replaced = types_for(a, &writer.count);
        if replaced {
            let _ = a.tx.send(close_envelope(a.channel_id));
            a.tx.cut(None); // the writer has said how far it got
        }
        !replaced
    });
    att.input_count = Some(writer.count.clone());
    session.writers.push(writer);
    if session.writers.len() > MAX_WRITERS {
        let idle = session.writers[..MAX_WRITERS]
            .iter()
            .position(|w| !session.attachments.iter().any(|a| types_for(a, &w.count)));
        if let Some(i) = idle {
            session.writers.remove(i);
        }
    }
    seq
}

/// Tell every attachment (except the one at `except`) who is attached now.
fn broadcast_presence(session: &Session, session_id: &str, except: Option<usize>) {
    if session.attachments.is_empty() {
        return;
    }
    let roster: Vec<AttachmentInfo> = session
        .attachments
        .iter()
        .map(roster_entry(session_id))
        .collect();
    for (i, a) in session.attachments.iter().enumerate() {
        if Some(i) == except {
            continue;
        }
        let _ = a.tx.send_roster(Envelope {
            msg_type: MsgType::Presence,
            payload: Payload::Presence(PresencePayload {
                attachments: roster.clone(),
            }),
        });
    }
}

fn session_data(channel_id: u32, data: &[u8]) -> Envelope {
    Envelope {
        msg_type: MsgType::SessionData,
        payload: Payload::SessionData(SessionDataPayload {
            channel_id,
            data: data.to_vec(),
        }),
    }
}

fn exit_envelope(channel_id: u32, code: i32) -> Envelope {
    Envelope {
        msg_type: MsgType::Exit,
        payload: Payload::Exit(ExitPayload { channel_id, code }),
    }
}

/// How much may wait for one attachment before the program waits for it. One that is alone holds the program up early; beside others a
/// slow one gets more room before they wait for it.
fn limit_of(session: &Session) -> usize {
    let open = session.attachments.iter().filter(|a| !a.tx.is_closed());
    if open.count() > 1 {
        MAX_WAITING_BESIDE_OTHERS
    } else {
        MAX_WAITING_BYTES
    }
}

fn close_envelope(channel_id: u32) -> Envelope {
    Envelope {
        msg_type: MsgType::Close,
        payload: Payload::Close(ClosePayload { channel_id }),
    }
}

#[cfg(test)]
mod tests {
    use super::super::output_queue::AttachmentOutput;
    use super::*;

    fn typed(data: &[u8]) -> Input {
        Input {
            data: data.to_vec(),
            held: None,
        }
    }

    /// The key "fp" is alice's, and opens the sessions of these tests.
    fn caller(user: &str, options: Option<&str>) -> Caller {
        let fingerprint = if user == "alice" { "fp" } else { user };
        Caller {
            username: user.into(),
            fingerprint: fingerprint.into(),
            conn_id: Some(7),
            permissions: KeyPermissions::from_options(fingerprint.into(), options),
            restricted: options.is_some(),
        }
    }

    impl SessionManager {
        /// Attach with the session's token, as `att.username`.
        async fn join(
            &self,
            id: &str,
            att: Attachment,
            from: Option<u64>,
            writer: Option<&str>,
        ) -> Result<u64, AttachError> {
            let who = caller(&att.username, None);
            self.attach_with_replay(id, &who, Proof::Token, att, from, writer)
                .await
        }
    }

    fn named(principal: &str) -> Principal {
        Principal::parse(principal).unwrap()
    }

    fn invitation(control: bool) -> Invitation {
        Invitation {
            control,
            until: Instant::now() + std::time::Duration::from_secs(60),
            used: false,
        }
    }

    fn login(user: &str, fingerprint: &str, options: Option<&str>) -> Caller {
        Caller {
            username: user.into(),
            fingerprint: fingerprint.into(),
            conn_id: None,
            permissions: KeyPermissions::from_options(fingerprint.into(), options),
            restricted: options.is_some(),
        }
    }

    /// Who gets what in a session that the key "fp" opened as alice, with these grants.
    #[tokio::test]
    async fn who_may_do_what_with_a_session() {
        use Access::{Control, Own, View};
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let owner = login("alice", "fp", None);
        let key = &"abcd".repeat(16);
        let shout = &key.to_uppercase();
        let grants = [("bob", Control), ("reader", View), (shout, Control)];
        for (principal, access) in grants {
            let given = mgr
                .grant(&id, &owner, &named(principal), Some(access))
                .await;
            assert_eq!(given, Change::Done);
        }
        for (token, control) in [("g", true), ("r", false)] {
            assert!(mgr.invite(&id, &owner, token, invitation(control)).await);
        }
        let guest = |control| Proof::Guest(if control { "g" } else { "r" });
        let rows: &[(&str, &str, Option<&str>, Proof<'_>, Option<Access>)] = &[
            // The key that opened it, whatever it calls itself and whatever its options are.
            ("alice", "fp", None, Proof::None, Some(Own)),
            ("mallory", "fp", Some("restrict"), Proof::None, Some(Own)),
            (
                "alice",
                "fp",
                Some("expires=2001-01-01T00:00:00Z"),
                Proof::None,
                None,
            ),
            // The same name.
            ("alice", "k", None, Proof::None, Some(Control)),
            ("alice", "", None, Proof::None, Some(Control)),
            ("alice", "k", Some("restrict"), Proof::None, None),
            ("alice", "k", Some("max-sessions=3"), Proof::None, None),
            ("alice", "k", Some("no-port-forwarding"), Proof::None, None),
            (
                "alice",
                "k",
                Some("capabilities=\"pty,exec\""),
                Proof::None,
                None,
            ),
            // Nothing.
            ("mallory", "k", None, Proof::None, None),
            ("mallory", "", None, Proof::None, None),
            // The token, up to what the key may do.
            ("mallory", "k", None, Proof::Token, Some(Control)),
            ("mallory", "k", Some("restrict"), Proof::Token, Some(View)),
            ("mallory", "k", Some("no-pty"), Proof::Token, Some(View)),
            (
                "mallory",
                "k",
                Some("restrict,permit-exec"),
                Proof::Token,
                Some(View),
            ),
            (
                "mallory",
                "k",
                Some("restrict,permit-pty"),
                Proof::Token,
                Some(Control),
            ),
            (
                "mallory",
                "k",
                Some("restrict,permit-pty,permit-exec"),
                Proof::Token,
                Some(Control),
            ),
            (
                "mallory",
                "k",
                Some("command=\"date\""),
                Proof::Token,
                Some(View),
            ),
            (
                "mallory",
                "k",
                Some("capabilities=\"pty\""),
                Proof::Token,
                Some(View),
            ),
            (
                "mallory",
                "k",
                Some("capabilities=\"pty,exec\""),
                Proof::Token,
                Some(Control),
            ),
            (
                "mallory",
                "k",
                Some("expires=2001-01-01T00:00:00Z"),
                Proof::Token,
                None,
            ),
            // A guest.
            ("mallory", "k", None, guest(false), Some(View)),
            ("mallory", "k", None, guest(true), Some(Control)),
            ("mallory", "k", Some("restrict"), guest(true), Some(View)),
            ("mallory", "k", None, Proof::Guest("other"), None),
            // Grants: a name for who proves it or gains nothing by it, a fingerprint for that key.
            ("bob", "k", None, Proof::None, Some(Control)),
            ("bob", "", None, Proof::None, Some(Control)),
            ("bob", "k", Some("restrict"), Proof::None, None),
            ("reader", "k", None, Proof::None, Some(View)),
            ("reader", "k", None, Proof::Token, Some(Control)),
            ("Bob", "k", None, Proof::None, None),
            ("x", key, None, Proof::None, Some(Control)),
            ("x", key, Some("restrict"), Proof::None, Some(View)),
            (key, "k", None, Proof::None, None),
        ];
        for (user, key, options, proof, expected) in rows {
            let who = login(user, key, *options);
            let decided = mgr
                .with_session(&id, |s| Ok(access::decide(s, &who, *proof)))
                .await
                .unwrap();
            assert_eq!(
                decided.map(|a| a.access),
                *expected,
                "{user} {key:?} {options:?} {proof:?}"
            );
        }
    }

    /// A session of a password login belongs to that user, not to a key that says the name.
    #[tokio::test]
    async fn a_password_login_owns_its_sessions() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        mgr.with_session_mut(&id, |s| {
            s.fingerprint = String::new();
            Ok(())
        })
        .await
        .unwrap();
        let access = async |who: Caller| mgr.access(&id, &who).await;
        assert_eq!(access(login("alice", "", None)).await, Some(Access::Own));
        let key = login("alice", "k", None);
        assert_eq!(access(key.clone()).await, Some(Access::Control));
        assert_eq!(
            mgr.grant(&id, &key, &named("bob"), Some(Access::View))
                .await,
            Change::Refused
        );
        assert_eq!(access(login("alice", "k", Some("restrict"))).await, None);
        assert_eq!(access(login("password:alice", "k", None)).await, None);
        assert_eq!(access(login("bob", "", None)).await, None);
    }

    /// What rests on a grant or an invitation ends, or shrinks, with it.
    #[tokio::test]
    async fn an_attachment_follows_its_grant() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let owner = login("alice", "fp", None);
        let mut bob = login("bob", "k", None);
        bob.conn_id = Some(7);
        let write = async |channel| {
            let input = typed(b"x");
            mgr.write_input(&id, Some(7), channel, input).await.unwrap()
        };
        assert_eq!(
            mgr.grant(&id, &owner, &named("bob"), Some(Access::Control))
                .await,
            Change::Done
        );
        let (att, mut rx) = attachment(3, "control");
        mgr.attach_with_replay(&id, &bob, Proof::None, att, None, None)
            .await
            .unwrap();
        assert!(write(3).await);
        assert_eq!(
            mgr.grant(&id, &bob, &named("carol"), Some(Access::View))
                .await,
            Change::Refused
        );
        assert_eq!(
            mgr.grant(&id, &owner, &named("bob"), Some(Access::View))
                .await,
            Change::Done
        );
        assert!(!write(3).await);
        assert!(mgr.push_output(&id, b"more").await);
        assert_eq!(
            mgr.grant(&id, &owner, &named("bob"), None).await,
            Change::Done
        );
        assert_eq!(mgr.access(&id, &bob).await, None);
        while rx.try_recv().is_some() {}
        assert!(mgr.push_output(&id, b"secret").await);
        assert!(rx.try_recv().is_none());

        let (att, _rx) = attachment(4, "control");
        assert!(mgr.invite(&id, &owner, "g", invitation(true)).await);
        let proof = Proof::Guest("g");
        mgr.attach_with_replay(&id, &bob, proof, att, None, None)
            .await
            .unwrap();
        assert!(write(4).await);
        mgr.gc().await;
        let back = async |who| mgr.take_invitation_back("g", who).await;
        assert_eq!(back(&bob).await, Change::Refused);
        assert_eq!(back(&owner).await, Change::Done);
        assert_eq!(back(&owner).await, Change::Nothing);
        assert!(!write(4).await);
    }

    /// Taking an invitation back while the guest is on the way in: after the server found the session of the token, before the guest
    /// is attached.
    #[tokio::test]
    async fn an_invitation_taken_back_while_the_guest_joins_lets_nobody_in() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let owner = login("alice", "fp", None);
        // Also somebody who may attach without it: with a token that is no longer good they do not.
        for who in [login("bob", "k", None), login("alice", "k", None)] {
            assert!(mgr.invite(&id, &owner, "g", invitation(true)).await);
            assert_eq!(mgr.invited_to("g").await.as_ref(), Some(&id));
            let back = mgr.take_invitation_back("g", &owner).await;
            assert_eq!(back, Change::Done);
            let (att, mut rx) = attachment(3, "control");
            let joined = mgr
                .attach_with_replay(&id, &who, Proof::Guest("g"), att, None, None)
                .await;
            assert!(matches!(joined, Err(AttachError::Invitation)));
            assert!(rx.try_recv().is_none());
            assert!(!mgr.is_attached(&id, 3).await);
        }
    }

    /// An invitation is for one guest and until its time; whom it lets in, it gives what it says, and it is used only by who came in.
    #[tokio::test]
    async fn an_invitation_is_used_once() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let owner = login("alice", "fp", None);
        let over = login("bob", "k", Some("expires=2001-01-01T00:00:00Z"));
        let bob = login("bob", "k", None);
        let second = login("alice", "k", None); // may control the session without an invitation
        let mut old = invitation(true);
        old.until = Instant::now();
        assert!(!mgr.invite(&id, &second, "x", invitation(true)).await);
        assert!(mgr.invite(&id, &owner, "old", old).await);
        assert!(mgr.invite(&id, &owner, "g", invitation(true)).await);
        assert!(mgr.invite(&id, &owner, "r", invitation(false)).await);
        let join = async |who, token, channel| {
            let (att, rx) = attachment(channel, "control");
            mgr.attach_with_replay(&id, who, Proof::Guest(token), att, None, None)
                .await
                .map(|_| rx) // who hears nothing any more counts as gone
        };
        assert!(matches!(
            join(&bob, "old", 1).await,
            Err(AttachError::Invitation)
        ));
        assert!(matches!(
            join(&over, "g", 1).await,
            Err(AttachError::Refused)
        ));
        let _bob = join(&bob, "g", 2).await.unwrap();
        assert!(mgr.may_write(&id, Some(7), 2).await);
        assert!(matches!(
            join(&bob, "g", 3).await,
            Err(AttachError::Invitation)
        ));
        let _second = join(&second, "r", 4).await.unwrap();
        assert!(!mgr.may_write(&id, Some(7), 4).await);
        mgr.gc().await;
        assert_eq!(mgr.invited_to("old").await, None);
        for (token, channel) in [("g", 2), ("r", 4)] {
            assert!(mgr.is_attached(&id, channel).await);
            let back = mgr.take_invitation_back(token, &owner).await;
            assert_eq!(back, Change::Done);
            assert!(!mgr.is_attached(&id, channel).await);
        }
    }

    /// One form for who a grant is for, whoever writes it; what is neither a name nor a whole fingerprint is nobody.
    #[tokio::test]
    async fn a_grant_is_taken_back_however_its_fingerprint_is_written() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let owner = login("alice", "fp", None);
        let key = "0123456789abcdef".repeat(4);
        let forms = [key.clone(), key.to_uppercase()];
        let who = login("x", &key, None);
        for given in &forms {
            for back in &forms {
                let access = Some(Access::Control);
                assert_eq!(
                    mgr.grant(&id, &owner, &named(given), access).await,
                    Change::Done
                );
                let (att, _rx) = attachment(3, "control");
                mgr.attach_with_replay(&id, &who, Proof::None, att, None, None)
                    .await
                    .unwrap();
                assert_eq!(
                    mgr.grant(&id, &owner, &named(back), None).await,
                    Change::Done
                );
                assert!(!mgr.is_attached(&id, 3).await);
                assert_eq!(
                    mgr.grant(&id, &owner, &named(back), None).await,
                    Change::Nothing
                );
            }
        }
        assert_eq!(
            mgr.grant(&id, &owner, &named("bob"), Some(Access::View))
                .await,
            Change::Done
        );
        assert_eq!(
            mgr.grant(&id, &owner, &named("Bob"), None).await,
            Change::Nothing
        );
        let coloned = "01:23:45:67:89:ab:cd:ef:".repeat(4);
        for nobody in [
            "",
            " bob",
            "bob\n",
            &key[..63],
            &key[..40],
            &format!("{key}0"),
            &format!("{key} "),
            &coloned,
            "SHA256:abcd",
        ] {
            assert_eq!(Principal::parse(nobody), None, "{nobody:?}");
        }
        for name in [
            "bob",
            "Bob",
            "deadbeef",
            "a:b",
            "bob@example.com",
            &key[..32],
        ] {
            assert_eq!(Principal::parse(name), Some(Principal::Name(name.into())));
        }
    }

    /// Every type of message has a rule, and one that names a session can be asked for it.
    #[test]
    fn every_message_has_a_rule() {
        use access::{rule, Rule};
        // They name no session: the connection's own id is asked for, which is never one.
        let nameless = [
            MsgType::Snapshot,
            MsgType::EchoAck,
            MsgType::EchoState,
            MsgType::TermSync,
            MsgType::TermDiff,
            MsgType::SessionUnlink,
            MsgType::NodeAnnounce,
            MsgType::TerminalConfig,
        ];
        let source = include_str!("access.rs");
        let of_session = &source[source.find("pub fn session_of").unwrap()..];
        let mut seen = 0;
        for t in (0..=255u8).filter_map(|n| MsgType::try_from(n).ok()) {
            seen += 1;
            if matches!(rule(t), Rule::Session(..)) {
                let named = of_session.contains(&format!("Payload::{t:?}(p)"));
                assert_ne!(named, nameless.contains(&t), "{t:?}");
            }
        }
        assert!(seen > 100);
    }

    async fn session_with_output(mgr: &SessionManager, output: &[u8]) -> String {
        let id = mgr
            .create(
                "alice".into(),
                "fp".into(),
                KeyPermissions::from_options("fp".into(), None),
                Some("sleep 30"),
                80,
                24,
                None,
                None,
                false,
            )
            .await
            .unwrap();
        assert!(mgr.push_output(&id, output).await);
        id
    }

    /// One size for everybody: the last one that somebody who controls the session asked for, also after a restart.
    #[tokio::test]
    async fn who_controls_a_session_gives_its_terminal_a_size() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let size = async || {
            mgr.with_session(&id, |s| Ok(s.io.as_pty().unwrap().size()))
                .await
                .unwrap()
        };
        let (typing, _rx) = attachment(1, "control");
        let (reading, _rx2) = attachment(2, "readonly");
        for a in [typing, reading] {
            mgr.add_attachment(&id, a, None).await.unwrap();
        }
        let steps = [
            (Some(7), 1, (100, 30), (100, 30)),
            (Some(7), 1, (0, 40), (100, 40)),
            (Some(7), 1, (90, 0), (90, 40)),
            (Some(7), 2, (10, 10), (90, 40)), // it only reads
            (Some(8), 1, (10, 10), (90, 40)), // another connection
            (None, 1, (10, 10), (90, 40)),
        ];
        for (conn_id, channel, (cols, rows), expected) in steps {
            mgr.resize(&id, conn_id, channel, cols, rows).await;
            assert_eq!(size().await, expected, "{conn_id:?} {channel}");
        }
        let owner = login("alice", "fp", None);
        let plan = mgr.plan_restart(&id, &owner, None).await.unwrap();
        assert_eq!(plan.size, (90, 40));
    }

    fn attachment(channel_id: u32, mode: &str) -> (Attachment, AttachmentOutput) {
        let (tx, rx) = AttachmentQueue::new();
        (
            Attachment {
                conn_id: Some(7),
                channel_id,
                mode: mode.into(),
                username: "alice".into(),
                identity: "fp".into(),
                basis: None,
                tx,
                input: None,
                input_count: None,
            },
            rx,
        )
    }

    /// Drain what is queued: (own Presence entry, replayed bytes, other messages).
    fn drain(rx: &mut AttachmentOutput) -> (Option<AttachmentInfo>, Vec<u8>, Vec<MsgType>) {
        let (mut own, mut data, mut rest) = (None, Vec::new(), Vec::new());
        while let Some(env) = rx.try_recv() {
            match env.payload {
                Payload::Presence(p) => {
                    if own.is_none() {
                        own = p.attachments.into_iter().find(|a| a.channel_id.is_some());
                    }
                }
                Payload::SessionData(d) => data.extend(d.data),
                _ => rest.push(env.msg_type),
            }
        }
        (own, data, rest)
    }

    #[tokio::test]
    async fn resume_replays_only_bytes_after_last_seq() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"hello world").await;

        let (att, mut rx) = attachment(5, "control");
        let from = mgr.join(&id, att, Some(6), None).await.unwrap();
        assert_eq!(from, 6);
        let (own, data, _) = drain(&mut rx);
        let own = own.expect("the caller's Presence entry");
        assert_eq!(own.channel_id, Some(5));
        assert_eq!(own.seq, Some(6), "seq of the first replayed byte");
        assert_eq!(data, b"world");

        // Live output follows on the same queue, after the replay.
        assert!(mgr.push_output(&id, b"!").await);
        let (_, live, _) = drain(&mut rx);
        assert_eq!(live, b"!");
    }

    #[tokio::test]
    async fn last_seq_zero_and_at_the_end() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"abc").await;
        let (att, mut rx) = attachment(1, "control");
        mgr.join(&id, att, Some(0), None).await.unwrap();
        assert_eq!(drain(&mut rx).1, b"abc");
        let (att, mut rx) = attachment(2, "control");
        mgr.join(&id, att, Some(3), None).await.unwrap();
        assert_eq!(drain(&mut rx).1, b"");
    }

    #[tokio::test]
    async fn gaps_are_refused_with_the_positions_named() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"abc").await;
        let (att, _rx) = attachment(1, "control");
        match mgr.join(&id, att, Some(10), None).await {
            Err(AttachError::Gap(m)) => assert!(m.contains("ahead of the session"), "{m}"),
            other => panic!("expected a gap, got {other:?}"),
        }
        // Overflow the 256 KiB ring so the start moves past 0.
        assert!(
            mgr.push_output(&id, &vec![b'x'; DEFAULT_RING_BUFFER_SIZE])
                .await
        );
        let (att, _rx) = attachment(2, "control");
        match mgr.join(&id, att, Some(1), None).await {
            Err(AttachError::Gap(m)) => {
                assert!(m.contains("starts at seq 3"), "{m}");
                assert!(m.contains("last_seq is 1"), "{m}");
            }
            other => panic!("expected a gap, got {other:?}"),
        }
        // Attach (no last_seq) still gets the retained tail, from its start.
        let (att, mut rx) = attachment(3, "control");
        assert_eq!(mgr.join(&id, att, None, None).await.unwrap(), 3);
        assert_eq!(drain(&mut rx).1.len(), DEFAULT_RING_BUFFER_SIZE);
    }

    #[tokio::test]
    async fn unknown_session_is_not_found() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let (att, _rx) = attachment(1, "control");
        assert!(matches!(
            mgr.join("nope", att, None, None).await,
            Err(AttachError::NotFound)
        ));
    }

    #[tokio::test]
    async fn dropped_connections_are_pruned_and_the_ring_keeps_filling() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"a").await;
        let (att, rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        assert_eq!(mgr.list().await[0].attached_count, 1);
        drop(rx); // the connection's forwarder ended
        assert!(mgr.push_output(&id, b"b").await);
        assert_eq!(
            mgr.list().await[0].attached_count,
            0,
            "pruned on the next push"
        );
        // ...but the output was retained for a later resume.
        let (att, mut rx) = attachment(2, "control");
        mgr.join(&id, att, Some(1), None).await.unwrap();
        assert_eq!(drain(&mut rx).1, b"b");
    }

    #[tokio::test]
    async fn only_a_control_attachment_of_the_same_connection_may_write() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let (control, _a) = attachment(1, "control");
        let (viewer, _b) = attachment(2, "readonly");
        mgr.add_attachment(&id, control, None).await.unwrap();
        mgr.add_attachment(&id, viewer, None).await.unwrap();
        let write = |conn, channel| mgr.write_input(&id, Some(conn), channel, typed(b"x"));
        assert!(write(7, 1).await.unwrap());
        assert!(!write(7, 2).await.unwrap(), "read-only");
        assert!(!write(8, 1).await.unwrap(), "another connection's channel");
        assert!(!write(7, 99).await.unwrap(), "no such channel");
    }

    #[tokio::test]
    async fn a_returning_writer_learns_its_count_and_its_old_attachment_is_cut_off() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let (first, mut first_rx) = attachment(1, "control");
        let (other, mut other_rx) = attachment(2, "control");
        mgr.add_attachment(&id, first, Some("w1")).await.unwrap();
        mgr.join(&id, other, None, Some("w2")).await.unwrap();
        let own = drain(&mut other_rx).0.unwrap();
        assert_eq!(own.input_seq, None, "a new writer has no count to report");
        assert!(mgr
            .write_input(&id, Some(7), 1, typed(b"abc"))
            .await
            .unwrap());
        assert!(mgr
            .write_input(&id, Some(7), 2, typed(b"12345"))
            .await
            .unwrap());

        // The old connection still looks alive when its writer comes back.
        let (back, mut back_rx) = attachment(3, "control");
        mgr.join(&id, back, Some(0), Some("w1")).await.unwrap();
        assert_eq!(drain(&mut back_rx).0.unwrap().input_seq, Some(3));
        assert_eq!(drain(&mut first_rx).2, vec![MsgType::Close]);
        assert!(
            !mgr.write_input(&id, Some(7), 1, typed(b"late"))
                .await
                .unwrap(),
            "late bytes on the old connection are dropped"
        );
        assert!(mgr.write_input(&id, Some(7), 2, typed(b"6")).await.unwrap());
        assert!(mgr.write_input(&id, Some(7), 3, typed(b"d")).await.unwrap());
        assert_eq!(mgr.list().await[0].attached_count, 2);

        for (channel, writer, count) in [(4, "w1", 4), (5, "w2", 6)] {
            let (att, mut rx) = attachment(channel, "control");
            mgr.join(&id, att, Some(0), Some(writer)).await.unwrap();
            assert_eq!(drain(&mut rx).0.unwrap().input_seq, Some(count));
        }
    }

    #[tokio::test]
    async fn writers_are_per_user_bounded_and_optional() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let resume = |user: &'static str, writer: Option<String>, mode: &'static str| {
            let (mut att, mut rx) = attachment(9, mode);
            att.username = user.into();
            let (mgr, id) = (&mgr, &id);
            async move {
                mgr.join(id, att, None, writer.as_deref()).await.unwrap();
                mgr.detach_channel(id, Some(7), 9).await.unwrap();
                drain(&mut rx).0.unwrap().input_seq
            }
        };
        let w = |s: &str| Some(s.to_string());
        assert_eq!(resume("alice", w("w"), "control").await, None);
        assert_eq!(resume("alice", w("w"), "control").await, Some(0));
        assert_eq!(resume("bob", w("w"), "control").await, None);
        assert_eq!(resume("alice", w("w"), "readonly").await, None);
        assert_eq!(resume("alice", None, "control").await, None);
        for bad in ["".to_string(), "x".repeat(65)] {
            assert_eq!(resume("alice", Some(bad.clone()), "control").await, None);
            assert_eq!(resume("alice", Some(bad), "control").await, None);
        }
        for i in 0..MAX_WRITERS {
            resume("alice", Some(format!("n{i}")), "control").await;
        }
        assert_eq!(resume("alice", w("w"), "control").await, None, "forgotten");
    }

    #[tokio::test]
    async fn exit_while_detached_lingers_until_the_next_attach_hears_it() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"bye").await;
        mgr.finish(&id, 3).await;
        assert_eq!(mgr.count().await, 1, "kept: nobody heard the exit");
        assert_eq!(
            mgr.count_for_fingerprint("fp").await,
            0,
            "but it no longer counts against the key's cap"
        );

        let (att, mut rx) = attachment(9, "control");
        mgr.join(&id, att, Some(0), None).await.unwrap();
        let (_, data, rest) = drain(&mut rx);
        assert_eq!(data, b"bye");
        assert_eq!(rest, vec![MsgType::Exit, MsgType::Close]);
        assert_eq!(mgr.count().await, 0, "dropped once the exit was delivered");
    }

    #[tokio::test]
    async fn exit_with_someone_attached_removes_the_session() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let (att, mut rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        mgr.finish(&id, 0).await;
        assert_eq!(drain(&mut rx).2, vec![MsgType::Exit, MsgType::Close]);
        assert_eq!(mgr.count().await, 0);
    }

    #[tokio::test]
    async fn detach_connection_removes_only_that_connections_attachments() {
        let mgr = SessionManager::new(8, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let (mine, _a) = attachment(1, "control");
        let (tx, _rx) = AttachmentQueue::new();
        let other = Attachment {
            conn_id: Some(8),
            channel_id: 2,
            mode: "control".into(),
            username: "bob".into(),
            identity: "bob".into(),
            basis: None,
            tx,
            input: None,
            input_count: None,
        };
        mgr.add_attachment(&id, mine, None).await.unwrap();
        mgr.add_attachment(&id, other, None).await.unwrap();
        mgr.detach_connection(7).await;
        assert_eq!(mgr.list().await[0].attached_count, 1);
        assert!(mgr.may_write(&id, Some(8), 2).await);
    }

    /// Push `total` bytes, as the output pump does.
    async fn pump(mgr: &SessionManager, id: &str, total: usize) {
        for _ in 0..total / 8192 {
            assert!(mgr.push_output(id, &[7; 8192]).await);
        }
    }

    const MIB: usize = 1024 * 1024;

    #[tokio::test(start_paused = true)]
    async fn output_waits_for_the_only_client_and_none_is_missing() {
        let mgr = Arc::new(SessionManager::new(8, 3600, 3600));
        let id = session_with_output(&mgr, b"").await;
        let (att, mut rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        let pumping = tokio::spawn({
            let (mgr, id) = (mgr.clone(), id.clone());
            async move { pump(&mgr, &id, 4 * MIB).await }
        });
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        let produced = |mgr: Arc<SessionManager>, id: String| async move {
            mgr.with_session(&id, |s| Ok(s.ring_buffer.total_written()))
                .await
                .unwrap() as usize
        };
        let waiting = produced(mgr.clone(), id.clone()).await;
        assert!((200_000..300_000).contains(&waiting), "{waiting} produced");
        assert_eq!(mgr.list().await[0].attached_count, 1, "it is not ended");

        let mut got = 0;
        while got < 4 * MIB {
            if let Payload::SessionData(d) = rx.recv().await.unwrap().payload {
                got += d.data.len();
            }
        }
        pumping.await.unwrap();
        assert_eq!(produced(mgr, id).await, 4 * MIB);
    }

    /// Attach a client of `user`, to a connection that takes `rate` bytes a second (0: nothing at all). What it gets: bytes, and the other messages.
    async fn client(
        mgr: &SessionManager,
        id: &str,
        channel: u32,
        mode: &str,
        user: &str,
        rate: f64,
    ) -> Arc<Mutex<(usize, Vec<Envelope>)>> {
        let (mut att, rx) = attachment(channel, mode);
        att.username = user.into();
        mgr.join(id, att, None, None).await.unwrap();
        let (to, mut connection) = tokio::sync::mpsc::channel(4);
        tokio::spawn(rx.forward(to, Some(channel)));
        let got = Arc::new(Mutex::new((0, Vec::new())));
        let all = got.clone();
        tokio::spawn(async move {
            if rate == 0.0 {
                return std::future::pending::<()>().await;
            }
            while let Some(envelope) = connection.recv().await {
                let Payload::SessionData(d) = &envelope.payload else {
                    all.lock().unwrap().1.push(envelope);
                    continue;
                };
                all.lock().unwrap().0 += d.data.len();
                if rate.is_finite() {
                    let time = d.data.len() as f64 / rate;
                    tokio::time::sleep(std::time::Duration::from_secs_f64(time)).await;
                }
            }
        });
        got
    }

    async fn attached(mgr: &SessionManager, id: &str) -> Vec<u32> {
        let sessions = mgr.sessions.read().await;
        sessions[id]
            .attachments
            .iter()
            .map(|a| a.channel_id)
            .collect()
    }

    /// Everything that waits for clients, of sessions that are over too.
    async fn waiting(mgr: &SessionManager) -> usize {
        let sessions = mgr.sessions.read().await;
        let live = sessions.values().flat_map(|s| &s.attachments);
        let live: usize = live.map(|a| a.tx.waiting()).sum();
        let rests = mgr.rests.lock().unwrap();
        live + rests.iter().map(Rest::waiting).sum::<usize>()
    }

    async fn secs_to_pump(mgr: &SessionManager, id: &str, total: usize) -> f64 {
        let start = tokio::time::Instant::now();
        pump(mgr, id, total).await;
        start.elapsed().as_secs_f64()
    }

    async fn manager_with_session() -> (Arc<SessionManager>, String) {
        let mgr = Arc::new(SessionManager::new(8, 3600, 3600));
        let id = session_with_output(&mgr, b"").await;
        (mgr, id)
    }

    const FAST: f64 = f64::INFINITY;

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_viewer_and_it_is_cut_off_with_a_reason() {
        for rate in [0.0, 6e3] {
            let (mgr, id) = manager_with_session().await;
            let owner = client(&mgr, &id, 1, "control", "alice", FAST).await;
            let viewer = client(&mgr, &id, 2, "readonly", "bob", rate).await;
            assert!(secs_to_pump(&mgr, &id, 30 * MIB).await < 0.1);
            assert_eq!(attached(&mgr, &id).await, [1, 2]);
            pump(&mgr, &id, 4 * MIB).await;
            assert_eq!(attached(&mgr, &id).await, [1]);
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            assert!(waiting(&mgr).await == 0, "what waited for it is dropped");
            assert_eq!(owner.lock().unwrap().0, 34 * MIB);
            if rate > 0.0 {
                let viewer = viewer.lock().unwrap();
                let [.., why, close] = &viewer.1[..] else {
                    panic!("{:?}", viewer.1)
                };
                assert!(matches!(&why.payload, Payload::Error(e)
                    if e.channel_id == Some(2) && e.message.contains("did not keep up") && e.message.contains(&id)));
                assert_eq!(close.msg_type, MsgType::Close);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_owner_sets_the_pace_and_stays_however_fast_a_viewer_is() {
        let (mgr, id) = manager_with_session().await;
        let owner = client(&mgr, &id, 1, "control", "alice", 1e5).await;
        let viewer = client(&mgr, &id, 2, "readonly", "bob", FAST).await;
        let secs = secs_to_pump(&mgr, &id, 20 * MIB).await;
        assert!((150.0..220.0).contains(&secs), "{secs} s");
        assert_eq!(attached(&mgr, &id).await, [1, 2]);
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert_eq!(viewer.lock().unwrap().0, 20 * MIB);
        assert_eq!(owner.lock().unwrap().0, 20 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn another_user_who_may_type_is_no_more_waited_for_than_a_viewer() {
        let (mgr, id) = manager_with_session().await;
        // It was there first, too.
        let _guest = client(&mgr, &id, 1, "control", "bob", 0.0).await;
        let _owner = client(&mgr, &id, 2, "control", "alice", FAST).await;
        assert!(secs_to_pump(&mgr, &id, 40 * MIB).await < 0.1);
        assert_eq!(attached(&mgr, &id).await, [2]);
        // Once the owner has gone it sets the pace.
        let guest = client(&mgr, &id, 3, "control", "bob", 1e6).await;
        detach(mgr.sessions.write().await.get_mut(&id).unwrap(), |a| {
            a.channel_id == 2
        });
        let secs = secs_to_pump(&mgr, &id, 20 * MIB).await;
        assert!((15.0..25.0).contains(&secs), "{secs} s");
        assert_eq!(attached(&mgr, &id).await, [3]);
        assert!(guest.lock().unwrap().0 > 15 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_whose_machine_sleeps_holds_up_its_second_one_for_30_s_once() {
        let (mgr, id) = manager_with_session().await;
        let _asleep = client(&mgr, &id, 1, "control", "alice", 0.0).await;
        let _here = client(&mgr, &id, 2, "control", "alice", FAST).await;
        let secs = secs_to_pump(&mgr, &id, 20 * MIB).await;
        assert!((30.0..33.0).contains(&secs), "{secs} s");
        assert_eq!(attached(&mgr, &id).await, [1, 2]);
        assert!(secs_to_pump(&mgr, &id, 20 * MIB).await < 0.1);
        assert_eq!(attached(&mgr, &id).await, [2]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_whose_machine_sleeps_is_not_cut_off_because_of_a_guest() {
        let (mgr, id) = manager_with_session().await;
        let _asleep = client(&mgr, &id, 1, "control", "alice", 0.0).await;
        let _guest = client(&mgr, &id, 2, "control", "bob", FAST).await;
        let _viewer = client(&mgr, &id, 3, "readonly", "bob", FAST).await;
        let wait = std::time::Duration::from_secs(600);
        let more = pump(&mgr, &id, 40 * MIB);
        assert!(tokio::time::timeout(wait, more).await.is_err(), "it waits");
        assert_eq!(attached(&mgr, &id).await, [1, 2, 3]);
        assert!(waiting(&mgr).await <= 5 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn very_many_viewers_that_are_each_a_little_behind_are_limited_too() {
        let (mgr, ids) = sessions(4, b"").await;
        for channel in 0..200 {
            let id = &ids[channel as usize % 4];
            let _ = client(&mgr, id, channel, "readonly", "bob", 0.0).await;
        }
        let mut most = 0;
        for _ in 0..12 {
            for id in &ids {
                pump(&mgr, id, MIB / 4).await;
                most = most.max(waiting(&mgr).await);
            }
        }
        assert!((200 * MIB..=265 * MIB).contains(&most), "{most}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_that_was_passed_over_is_waited_for_again_when_it_has_caught_up() {
        let (mgr, id) = manager_with_session().await;
        let (att, mut rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        let _other = client(&mgr, &id, 2, "control", "alice", FAST).await;
        pump(&mgr, &id, 10 * MIB).await;
        let first = async || {
            let sessions = mgr.sessions.read().await;
            pace_setter(&sessions[&id]).unwrap().channel_id
        };
        assert_eq!(first().await, 2);
        rx.recv().await.unwrap();
        assert_eq!(first().await, 2, "it is still far behind");
        while rx.try_recv().is_some() {}
        assert_eq!(first().await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn with_only_viewers_the_program_goes_on() {
        let (mgr, id) = manager_with_session().await;
        let _stuck = client(&mgr, &id, 1, "readonly", "bob", 0.0).await;
        let reads = client(&mgr, &id, 2, "readonly", "carol", FAST).await;
        for _ in 0..20 {
            pump(&mgr, &id, 5 * MIB).await;
            assert!(waiting(&mgr).await <= 40 * MIB);
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        assert_eq!(attached(&mgr, &id).await, [2]);
        assert_eq!(reads.lock().unwrap().0, 100 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn there_is_a_limit_for_all_viewers_of_all_sessions_together() {
        // A session whose last client was cut off is kept for one that comes back.
        let mgr = SessionManager::new(100, 3600, 3600);
        let id = session_with_output(&mgr, b"").await;
        let other = session_with_output(&mgr, b"").await;
        for (i, id) in [&id, &other].into_iter().enumerate() {
            let first = i as u32 * 100;
            let _ = client(&mgr, id, first, "control", "alice", FAST).await;
            for channel in 1..=20 {
                let _ = client(&mgr, id, first + channel, "readonly", "bob", 0.0).await;
            }
        }
        let mut most = 0;
        for _ in 0..10 {
            pump(&mgr, &id, MIB).await;
            pump(&mgr, &other, MIB).await;
            most = most.max(waiting(&mgr).await);
        }
        assert!((200 * MIB..=265 * MIB).contains(&most), "{most}");
        assert!(attached(&mgr, &id).await.contains(&0));
        assert!(attached(&mgr, &other).await.contains(&100));
        // Nor does it help to end the sessions, and to begin others.
        for channel in 0..12 {
            let id = session_with_output(&mgr, b"").await;
            let _ = client(&mgr, &id, 1000 + channel, "readonly", "bob", 0.0).await;
            pump(&mgr, &id, 30 * MIB).await;
            match channel % 2 {
                0 => mgr.finish(&id, 0).await,
                _ => mgr.remove(&id).await.unwrap(),
            }
            assert!(waiting(&mgr).await <= 265 * MIB);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_was_cut_off_can_attach_again_and_costs_nobody_time() {
        let (mgr, id) = manager_with_session().await;
        let _owner = client(&mgr, &id, 1, "control", "alice", FAST).await;
        for channel in 2..8 {
            // In the middle of the output it begins with what is retained.
            let viewer = client(&mgr, &id, channel, "readonly", "bob", 1e5).await;
            assert!(secs_to_pump(&mgr, &id, 36 * MIB).await < 0.1);
            assert_eq!(attached(&mgr, &id).await, [1]);
            let own = viewer.lock().unwrap().1[0].payload.clone();
            assert!(
                matches!(own, Payload::Presence(p) if p.attachments[0].channel_id == Some(channel))
            );
        }
        assert!(waiting(&mgr).await <= MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn what_waits_for_one_that_leaves_is_dropped() {
        let (mgr, id) = manager_with_session().await;
        let _owner = client(&mgr, &id, 1, "control", "alice", FAST).await;
        let (att, rx) = attachment(2, "readonly");
        mgr.join(&id, att, None, None).await.unwrap();
        let (to, mut connection) = tokio::sync::mpsc::channel(1);
        let forwarding = tokio::spawn(rx.forward(to, None));
        pump(&mgr, &id, 20 * MIB).await;
        mgr.detach_channel(&id, Some(7), 2).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(waiting(&mgr).await < MIB);
        let mut left = 0;
        while connection.recv().await.is_some() {
            left += 1;
        }
        assert!(left < 10, "{left} messages were still sent");
        forwarding.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_lets_the_output_go_on() {
        let mgr = Arc::new(SessionManager::new(8, 3600, 3600));
        let id = session_with_output(&mgr, b"").await;
        let (att, _rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        let pumping = tokio::spawn({
            let (mgr, id) = (mgr.clone(), id.clone());
            async move { pump(&mgr, &id, 4 * MIB).await }
        });
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert!(!pumping.is_finished());
        mgr.detach_connection(7).await;
        tokio::time::timeout(std::time::Duration::from_secs(10), pumping)
            .await
            .expect("nobody is waited for")
            .unwrap();
    }

    async fn sessions(n: usize, output: &[u8]) -> (SessionManager, Vec<String>) {
        let mgr = SessionManager::new(1000, 3600, 3600);
        let mut ids = Vec::new();
        for _ in 0..n {
            ids.push(session_with_output(&mgr, output).await);
        }
        (mgr, ids)
    }

    #[tokio::test(start_paused = true)]
    async fn a_user_with_one_viewer_keeps_it_while_more_waits_for_another_user() {
        let (mgr, ids) = sessions(2, b"").await;
        let _ = client(&mgr, &ids[0], 1, "readonly", "bob", 0.0).await;
        pump(&mgr, &ids[0], 30 * MIB).await;
        for n in 0..13 {
            let _ = client(&mgr, &ids[1], 100 + n, "readonly", "carol", 0.0).await;
        }
        pump(&mgr, &ids[1], 20 * MIB).await;
        // The furthest behind, but of a user with little.
        assert_eq!(attached(&mgr, &ids[0]).await, [1]);
        let others = attached(&mgr, &ids[1]).await.len();
        assert!(others > 0 && others < 13, "{others}");
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_that_end_with_a_little_waiting_for_each_are_limited_too() {
        let mgr = SessionManager::new(8, 3600, 3600);
        for n in 0..90 {
            let id = session_with_output(&mgr, b"").await;
            let _ = client(&mgr, &id, n, "readonly", "bob", 0.0).await;
            pump(&mgr, &id, 3 * MIB + MIB / 2).await;
            mgr.finish(&id, 0).await;
            assert!(waiting(&mgr).await <= 256 * MIB);
        }
        assert!(waiting(&mgr).await > 200 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_was_behind_when_the_turn_came_to_it_counts() {
        for ends in [true, false] {
            let (mgr, ids) = sessions(12, b"").await;
            for (n, id) in ids.iter().enumerate() {
                let n = n as u32;
                let _ = client(&mgr, id, n, "control", "alice", FAST).await;
                let _ = client(&mgr, id, 100 + n, "control", "alice", 0.0).await;
                pump(&mgr, id, 30 * MIB).await;
                mgr.detach_channel(id, Some(7), n).await.unwrap();
                if ends {
                    mgr.finish(id, 0).await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                // What a live one may have waiting anyway is not in the total.
                assert!(waiting(&mgr).await <= (256 + 4 * (n as usize + 1)) * MIB);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_sent_on_attaching_is_limited_too() {
        let (mgr, ids) = sessions(24, &vec![1; 256 * 1024]).await;
        for (n, id) in ids.iter().enumerate() {
            for channel in 0..50 {
                let channel = n as u32 * 100 + channel;
                let _ = client(&mgr, id, channel, "readonly", "bob", 0.0).await;
            }
            assert!(waiting(&mgr).await <= 257 * MIB);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_newest_roster_waits_and_it_counts() {
        let (mgr, id) = manager_with_session().await;
        let (att, mut rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        for _ in 0..3 {
            for channel in 2..=60 {
                let _ = client(&mgr, &id, channel, "readonly", "bob", FAST).await;
            }
            for channel in 3..=60 {
                mgr.detach_channel(&id, Some(7), channel).await.unwrap();
            }
        }
        let _ = client(&mgr, &id, 3, "readonly", "bob", FAST).await;
        let waits = async || mgr.sessions.read().await[&id].attachments[0].tx.waiting();
        // Three are attached, and the entry of each counts for about 250 bytes.
        let counted = waits().await;
        assert!((500..2000).contains(&counted), "{counted}");
        let first = rx.try_recv().unwrap();
        let Payload::Presence(p) = first.payload else {
            panic!("{first:?}")
        };
        assert_eq!(p.attachments.len(), attached(&mgr, &id).await.len());
        assert!(rx.try_recv().is_none());
        assert_eq!(waits().await, 0);
        // The next one is sent again.
        mgr.detach_channel(&id, Some(7), 3).await.unwrap();
        assert!(rx.try_recv().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn as_many_can_attach_as_may_and_the_owner_after_them() {
        let (mgr, id) = manager_with_session().await;
        let join = async |channel, mode: &str, user: &str, writer| {
            let (mut att, rx) = attachment(channel, mode);
            att.username = user.into();
            let done = mgr.join(&id, att, None, writer).await;
            done.map(|_| rx)
        };
        let mut all = vec![join(1, "control", "bob", Some("w")).await.unwrap()];
        for channel in 2..=64 {
            all.push(join(channel, "readonly", "bob", None).await.unwrap());
        }
        for mode in ["readonly", "control"] {
            let refused = join(99, mode, "bob", Some("new")).await;
            assert!(matches!(refused, Err(AttachError::Full(why)) if why.contains("(64)")));
        }
        // A writer that comes back takes its own place.
        all[0] = join(100, "control", "bob", Some("w")).await.unwrap();
        for channel in 201..=207 {
            all.push(join(channel, "readonly", "alice", None).await.unwrap());
        }
        // The last place of the owner is for typing.
        assert!(join(208, "readonly", "alice", None).await.is_err());
        all.push(join(208, "control", "alice", None).await.unwrap());
        assert!(join(209, "control", "alice", None).await.is_err());
        // One that has gone makes room, whether or not that was noticed.
        all.truncate(63);
        assert!(join(210, "readonly", "bob", None).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_on_a_slow_link_stays_beside_a_second_client_of_its_own() {
        let (mgr, id) = manager_with_session().await;
        let (att, mut rx) = attachment(1, "control");
        mgr.add_attachment(&id, att, None).await.unwrap();
        let _second = client(&mgr, &id, 2, "control", "alice", FAST).await;
        // 20 KB/s, seen in steps of 512 KiB.
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(26)).await;
                let mut took = 0;
                while took < 512 * 1024 {
                    match rx.recv().await.map(|e| e.payload) {
                        Some(Payload::SessionData(d)) => took += d.data.len(),
                        Some(_) => {}
                        None => return,
                    }
                }
            }
        });
        let secs = secs_to_pump(&mgr, &id, 40 * MIB).await;
        assert_eq!(attached(&mgr, &id).await, [1, 2]);
        assert!(secs > 1000.0, "{secs}");
    }

    #[tokio::test]
    async fn nothing_counts_any_more_once_the_connection_is_gone() {
        let (tx, rx) = AttachmentQueue::new();
        let presence = || Envelope {
            msg_type: MsgType::Presence,
            payload: Payload::Presence(PresencePayload {
                attachments: vec![],
            }),
        };
        tx.send_roster(presence()).unwrap();
        tx.send(session_data(1, &[1; 1000])).unwrap();
        drop(rx);
        assert_eq!(tx.waiting(), 0);
        assert!(tx.send(exit_envelope(1, 0)).is_err());
        assert!(tx.send_roster(presence()).is_err());
        assert!(tx.send_roster(presence()).is_err());
        assert_eq!(tx.waiting(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_gets_the_end_and_the_exit_however_much_waits_for_others() {
        for with_viewer in [true, false] {
            let (mgr, ids) = sessions(if with_viewer { 4 } else { 40 }, b"").await;
            let mine = session_with_output(&mgr, b"").await;
            let owner = client(&mgr, &mine, 9000, "control", "alice", 1e6).await;
            if with_viewer {
                let _ = client(&mgr, &mine, 9001, "readonly", "alice", FAST).await;
            }
            for (n, id) in ids.iter().enumerate() {
                for c in 0..60 {
                    let _ = client(&mgr, id, n as u32 * 100 + c, "readonly", "bob", 0.0).await;
                }
                let each = if with_viewer { 3 * MIB / 2 } else { MIB / 8 };
                pump(&mgr, id, each).await;
            }
            assert!(waiting(&mgr).await > 240 * MIB);
            let total = if with_viewer {
                3 * MIB
            } else {
                MIB / 4 - 16384
            };
            pump(&mgr, &mine, total).await;
            mgr.finish(&mine, 7).await;
            assert!(waiting(&mgr).await <= 257 * MIB);
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let got = owner.lock().unwrap();
            assert_eq!(got.0, total);
            let exit = got.1.iter().rev().nth(1).map(|e| &e.payload);
            assert!(
                matches!(exit, Some(Payload::Exit(e)) if e.code == 7),
                "{exit:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn even_those_who_set_the_pace_are_limited_when_their_sessions_are_over() {
        let mgr = SessionManager::new(100, 3600, 3600);
        for n in 0..70 {
            let id = session_with_output(&mgr, b"").await;
            let _ = client(&mgr, &id, n, "control", "alice", 0.0).await;
            let _ = client(&mgr, &id, 100 + n, "readonly", "alice", FAST).await;
            pump(&mgr, &id, 15 * MIB / 4).await;
            mgr.finish(&id, 0).await;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            assert!(waiting(&mgr).await <= 256 * MIB);
        }
        assert!(waiting(&mgr).await > 240 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_whose_session_goes_on_stays_however_much_waits_for_ended_ones() {
        let mgr = Arc::new(SessionManager::new(1000, 3600, 3600));
        let mine = session_with_output(&mgr, b"").await;
        let _owner = client(&mgr, &mine, 9000, "control", "alice", 0.0).await;
        let _ = client(&mgr, &mine, 9001, "readonly", "alice", FAST).await;
        let more = tokio::spawn({
            let (mgr, mine) = (mgr.clone(), mine.clone());
            async move { pump(&mgr, &mine, 8 * MIB).await }
        });
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for n in 0..80 {
            let id = session_with_output(&mgr, b"").await;
            let _ = client(&mgr, &id, n, "control", "alice", 0.0).await;
            let _ = client(&mgr, &id, 100 + n, "readonly", "alice", FAST).await;
            pump(&mgr, &id, 4 * MIB - 200 * 1024).await;
            mgr.finish(&id, 0).await;
            assert!(attached(&mgr, &mine).await.contains(&9000), "after {n}");
        }
        assert!(!more.is_finished(), "the program waits for it");
        more.abort();
    }
}
