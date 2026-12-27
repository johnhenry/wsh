//! Session management: PTY lifecycle, ring buffer, recording.

pub mod access;
pub mod input;
pub mod manager;
pub mod output_queue;
pub mod pipes;
pub mod pty;
pub mod recording;
pub mod ring_buffer;
pub mod signals;

pub use access::{Access, Caller, Invitation, Principal, Proof};
pub use manager::{AttachError, Attachment, Session, SessionInfo, SessionManager};
pub use pty::PtyHandle;
pub use recording::{RecordingEntry, RecordingEvent, SessionRecorder};
pub use ring_buffer::RingBuffer;
