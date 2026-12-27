//! The Wisp protocol's frames (<https://github.com/MercuryWorkshop/wisp-protocol>, versions 1 and 2), read and written here with no
//! dependency (wsh #368). The Rust half of `src/wisp/frames.mjs`: both run `spec/wisp-frames.vectors.json`.
//!
//! A frame is `type (u8) | stream id (u32) | payload`, every number little-endian:
//!
//! | Frame | Type | Payload |
//! |---|---|---|
//! | CONNECT | 0x01 | stream type (u8), port (u16), host (UTF-8, the rest) |
//! | DATA | 0x02 | the bytes |
//! | CONTINUE | 0x03 | DATA frames the receiver may send before the next CONTINUE (u32) |
//! | CLOSE | 0x04 | reason (u8): [`crate::relay_guard::close_reason`] |
//! | INFO | 0x05 | version 2 only: major (u8), minor (u8), extensions: id (u8), length (u32), that many bytes |
//!
//! Reading judges only the shape. What a frame means (an unknown stream type, a CONTINUE from a client, INFO on another stream than
//! 0) is for the session, and where a CONNECT may go is for [`crate::relay_guard`]. Nothing here opens a socket.

/// Bytes before a frame's payload.
pub const HEADER_BYTES: usize = 5;

const CONNECT: u8 = 0x01;
const DATA: u8 = 0x02;
const CONTINUE: u8 = 0x03;
const CLOSE: u8 = 0x04;
const INFO: u8 = 0x05;

/// Bytes of an INFO extension before its payload.
const EXTENSION_HEAD: usize = 5;

/// The stream types a CONNECT names.
pub mod stream_type {
    /// A TCP connection.
    pub const TCP: u8 = 0x01;
    /// UDP datagrams, one a DATA frame.
    pub const UDP: u8 = 0x02;
}

/// The version 2 extension ids the protocol defines.
pub mod extension_id {
    /// UDP streams.
    pub const UDP: u8 = 0x01;
    /// Password authentication.
    pub const PASSWORD: u8 = 0x02;
    /// Key authentication.
    pub const KEY: u8 = 0x03;
    /// A message of the day.
    pub const MOTD: u8 = 0x04;
    /// Confirmation that a stream is open.
    pub const STREAM_OPEN: u8 = 0x05;
}

/// One extension of an INFO frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    /// Its id: [`extension_id`], or one nobody defines.
    pub id: u8,
    /// Its own bytes.
    pub payload: &'a [u8],
}

/// One frame. The bytes it holds are borrowed from the message it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Open `stream_id` to `host:port`.
    Connect {
        /// The stream to open.
        stream_id: u32,
        /// [`stream_type`], or one nobody defines.
        stream_type: u8,
        /// The destination port; 0 is a frame, and no destination.
        port: u16,
        /// The destination as it was sent: a name or an address, not normalized. Bytes that are not UTF-8 are replacement characters
        /// here: a bad host fails its own stream, not the connection.
        host: String,
    },
    /// Bytes of a stream.
    Data {
        /// The stream.
        stream_id: u32,
        /// The bytes.
        data: &'a [u8],
    },
    /// The sender of the CONTINUE takes `remaining` more DATA frames on `stream_id` (0: the first grant of every stream).
    Continue {
        /// The stream, or 0.
        stream_id: u32,
        /// DATA frames.
        remaining: u32,
    },
    /// The stream is over.
    Close {
        /// The stream.
        stream_id: u32,
        /// Why.
        reason: u8,
    },
    /// The version 2 handshake.
    Info {
        /// 0 in a handshake; a session refuses another.
        stream_id: u32,
        /// The major version.
        major: u8,
        /// The minor version.
        minor: u8,
        /// What the sender offers.
        extensions: Vec<Extension<'a>>,
    },
}

/// Bytes that are not a Wisp frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// Shorter than the type and the stream id.
    #[error("not a Wisp frame: shorter than its header")]
    Header,
    /// A type the protocol does not have.
    #[error("not a Wisp frame: type {0:#04x}")]
    Type(u8),
    /// Too few bytes for its type.
    #[error("not a Wisp frame: a {0} of {1} payload bytes")]
    Payload(&'static str, usize),
    /// An INFO whose extensions do not fit in it.
    #[error("not a Wisp frame: an INFO extension longer than the frame")]
    Extension,
}

/// One frame, read. Bytes after a CONTINUE's or a CLOSE's fields are ignored.
pub fn parse(bytes: &[u8]) -> Result<Frame<'_>, FrameError> {
    let (head, payload) = bytes
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(FrameError::Header)?;
    let [kind, a, b, c, d] = *head;
    let stream_id = u32::from_le_bytes([a, b, c, d]);
    let short = |name| FrameError::Payload(name, payload.len());
    match kind {
        CONNECT => {
            let (&[stream_type, lo, hi], host) = payload
                .split_first_chunk::<3>()
                .ok_or_else(|| short("CONNECT"))?;
            Ok(Frame::Connect {
                stream_id,
                stream_type,
                port: u16::from_le_bytes([lo, hi]),
                host: String::from_utf8_lossy(host).into_owned(),
            })
        }
        DATA => Ok(Frame::Data {
            stream_id,
            data: payload,
        }),
        CONTINUE => {
            let (n, _) = payload
                .split_first_chunk::<4>()
                .ok_or_else(|| short("CONTINUE"))?;
            Ok(Frame::Continue {
                stream_id,
                remaining: u32::from_le_bytes(*n),
            })
        }
        CLOSE => {
            let reason = *payload.first().ok_or_else(|| short("CLOSE"))?;
            Ok(Frame::Close { stream_id, reason })
        }
        INFO => {
            let (&[major, minor], mut rest) = payload
                .split_first_chunk::<2>()
                .ok_or_else(|| short("INFO"))?;
            let mut extensions = Vec::new();
            while !rest.is_empty() {
                let (&[id, a, b, c, d], after) = rest
                    .split_first_chunk::<EXTENSION_HEAD>()
                    .ok_or(FrameError::Extension)?;
                let length = usize::try_from(u32::from_le_bytes([a, b, c, d]))
                    .map_err(|_| FrameError::Extension)?;
                let (payload, next) = after
                    .split_at_checked(length)
                    .ok_or(FrameError::Extension)?;
                extensions.push(Extension { id, payload });
                rest = next;
            }
            Ok(Frame::Info {
                stream_id,
                major,
                minor,
                extensions,
            })
        }
        other => Err(FrameError::Type(other)),
    }
}

fn start(kind: u8, stream_id: u32, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_BYTES + size);
    out.push(kind);
    out.extend_from_slice(&stream_id.to_le_bytes());
    out
}

/// A CONNECT frame: open `stream_id` to `host:port`.
pub fn connect(stream_id: u32, stream_type: u8, port: u16, host: &str) -> Vec<u8> {
    let mut out = start(CONNECT, stream_id, 3 + host.len());
    out.push(stream_type);
    out.extend_from_slice(&port.to_le_bytes());
    out.extend_from_slice(host.as_bytes());
    out
}

/// A DATA frame. A relay cuts what it reads so that no message passes its transport's largest.
pub fn data(stream_id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = start(DATA, stream_id, bytes.len());
    out.extend_from_slice(bytes);
    out
}

/// A CONTINUE frame: `remaining` more DATA frames may be sent on `stream_id` (0: the first grant of every stream).
pub fn continue_(stream_id: u32, remaining: u32) -> Vec<u8> {
    let mut out = start(CONTINUE, stream_id, 4);
    out.extend_from_slice(&remaining.to_le_bytes());
    out
}

/// A CLOSE frame; `reason` is one of [`crate::relay_guard::close_reason`].
pub fn close(stream_id: u32, reason: u8) -> Vec<u8> {
    let mut out = start(CLOSE, stream_id, 1);
    out.push(reason);
    out
}

/// An INFO frame, on stream 0.
///
/// # Panics
/// When an extension's payload is 4 GiB or longer, which its length field cannot say.
pub fn info(major: u8, minor: u8, extensions: &[Extension<'_>]) -> Vec<u8> {
    let size: usize = extensions
        .iter()
        .map(|e| EXTENSION_HEAD + e.payload.len())
        .sum();
    let mut out = start(INFO, 0, 2 + size);
    out.extend_from_slice(&[major, minor]);
    for e in extensions {
        let length = u32::try_from(e.payload.len()).expect("an extension's payload under 4 GiB");
        out.push(e.id);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(e.payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../spec/wisp-frames.vectors.json")).unwrap()
    }

    fn as_json(frame: &Frame<'_>) -> Value {
        match frame {
            Frame::Connect {
                stream_id,
                stream_type,
                port,
                host,
            } => {
                json!({ "type": "connect", "streamId": stream_id, "streamType": stream_type, "port": port, "host": host })
            }
            Frame::Data { stream_id, data } => {
                json!({ "type": "data", "streamId": stream_id, "data": hex::encode(data) })
            }
            Frame::Continue {
                stream_id,
                remaining,
            } => {
                json!({ "type": "continue", "streamId": stream_id, "remaining": remaining })
            }
            Frame::Close { stream_id, reason } => {
                json!({ "type": "close", "streamId": stream_id, "reason": reason })
            }
            Frame::Info {
                stream_id,
                major,
                minor,
                extensions,
            } => {
                let list: Vec<Value> = extensions
                    .iter()
                    .map(|e| json!({ "id": e.id, "payload": hex::encode(e.payload) }))
                    .collect();
                json!({ "type": "info", "streamId": stream_id, "major": major, "minor": minor, "extensions": list })
            }
        }
    }

    fn write(frame: &Frame<'_>) -> Vec<u8> {
        match frame {
            Frame::Connect {
                stream_id,
                stream_type,
                port,
                host,
            } => connect(*stream_id, *stream_type, *port, host),
            Frame::Data {
                stream_id,
                data: bytes,
            } => data(*stream_id, bytes),
            Frame::Continue {
                stream_id,
                remaining,
            } => continue_(*stream_id, *remaining),
            Frame::Close { stream_id, reason } => close(*stream_id, *reason),
            Frame::Info {
                major,
                minor,
                extensions,
                ..
            } => info(*major, *minor, extensions),
        }
    }

    #[test]
    fn the_shared_vectors_hold() {
        let v = vectors();
        let frames = v["frames"].as_array().unwrap();
        assert!(frames.len() >= 19);
        for case in frames {
            let name = case["name"].as_str().unwrap();
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let frame = parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(as_json(&frame), case["frame"], "{name}");
            if case["canonical"] != json!(false) {
                assert_eq!(write(&frame), bytes, "{name}: written");
            }
        }
        let refused = v["refused"].as_array().unwrap();
        assert!(refused.len() >= 14);
        for case in refused {
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            assert!(parse(&bytes).is_err(), "{}", case["name"]);
        }
    }

    #[test]
    fn no_bytes_make_the_reader_panic_and_what_is_written_reads_back() {
        let mut seed = 11u32;
        let mut rand = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            (seed >> 8) % n
        };
        let mut read = 0;
        for _ in 0..50_000 {
            let bytes: Vec<u8> = (0..rand(24))
                .map(|at| if at == 0 { rand(7) } else { rand(256) } as u8)
                .collect();
            let Ok(frame) = parse(&bytes) else { continue };
            read += 1;
            let mut want = frame.clone();
            if let Frame::Info { stream_id, .. } = &mut want {
                *stream_id = 0; // written on stream 0 always
            }
            assert_eq!(parse(&write(&frame)), Ok(want), "{bytes:?}");
        }
        assert!(read > 5_000, "{read}");
    }
}
