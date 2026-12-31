//! Who may do what with a session: the one place that decides.
//!
//! Every message that names a session, or a channel of one, asks here (through `SessionManager`, under the session's lock).
//!
//! 1. The key that opened a session owns it (for a password login: the user who opened it with a password). The user name of a
//!    key login is what the client says, so it proves nothing by itself.
//! 2. Somebody else has what one of these gives: the session's token, a grant, a guest invitation, or the same user name.
//!    A name (the owner's, or the one in a grant) counts only for a login that proves it (a password), or for a key without any
//!    option: that key may do everything as this server's own account anyway, so it gains nothing by saying a name. A grant to
//!    a key with options names the key's fingerprint.
//! 3. None of these gives more than the login itself allows. Controlling somebody else's session (typing, signals, a restart)
//!    is running commands in a terminal: only a key that may open both a pty and an exec channel, and is not tied to one
//!    command, does that. Any other key only reads.
//!
//! All sessions run as the account of this server (it never changes the account), which is what rule 2 rests on.

use super::manager::Session;
use crate::auth::permissions::{KeyPermissions, KeyRequest};
use std::time::Instant;
use wsh_core::messages::{MsgType, Payload};

/// What somebody may do with a session. Each includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// Read its output.
    View,
    /// Type, send signals, restart it, change it.
    Control,
    /// Let others in.
    Own,
}

impl Access {
    /// What the `permissions` of a `SessionGrant` give; `None` if they name nothing that is known.
    pub fn of_grant(permissions: &[String]) -> Option<Self> {
        let has = |names: &[&str]| permissions.iter().any(|p| names.contains(&p.as_str()));
        if has(&["control", "write"]) {
            Some(Access::Control)
        } else {
            has(&["read"]).then_some(Access::View)
        }
    }

    /// The attachment mode for it.
    pub fn mode(self) -> &'static str {
        if self >= Access::Control {
            "control"
        } else {
            "readonly"
        }
    }
}

/// Who a grant is for. Made in one way only (`Principal::parse`), so that what grants, what asks and what takes back agree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    /// A key's fingerprint, in small letters. 64 hex digits are always one, never a name.
    Key(String),
    /// A user name, letter for letter: "Bob" and "bob" are two.
    Name(String),
}

impl Principal {
    /// `None` for what is nobody: empty, with spaces around it, or a fingerprint that is cut off or written in another way.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.replace(':', "");
        let hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
        if hex && text.len() == 64 {
            return Some(Principal::Key(text.to_ascii_lowercase()));
        }
        let other_form = text.to_ascii_lowercase().starts_with("sha256:");
        let nobody = text.is_empty() || text.trim() != text;
        // An id of 32 hex digits may well be a user name.
        let part = hex && digits.len() > 32;
        (!nobody && !other_form && !part).then(|| Principal::Name(text.to_string()))
    }
}

/// An invitation for one guest. It stays with its session, also when it was used: who takes it back ends what came from it.
#[derive(Debug, Clone)]
pub struct Invitation {
    pub control: bool,
    /// It can be used until then.
    pub until: Instant,
    pub used: bool,
}

impl Invitation {
    pub fn is_open(&self) -> bool {
        !self.used && Instant::now() < self.until
    }
}

/// What an attachment rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    Grant(Principal),
    /// The token of an invitation.
    Guest(String),
}

/// A connection that asks for something.
#[derive(Debug, Clone)]
pub struct Caller {
    pub username: String,
    /// Empty for a password login.
    pub fingerprint: String,
    pub conn_id: Option<u64>,
    /// What the options of its key allow.
    pub permissions: KeyPermissions,
    /// Whether its key has any option at all (or is not known).
    pub restricted: bool,
}

/// Who somebody is to a session: the key, or the user for a password login.
pub fn identity(username: &str, fingerprint: &str) -> String {
    if fingerprint.is_empty() {
        format!("password:{username}")
    } else {
        fingerprint.to_string()
    }
}

impl Caller {
    pub fn identity(&self) -> String {
        identity(&self.username, &self.fingerprint)
    }

    fn name_counts(&self) -> bool {
        self.fingerprint.is_empty() || !self.restricted
    }

    /// The most this login may do with a session that is not its own.
    fn most(&self) -> Access {
        let may = |request| self.permissions.check(request, 0).is_ok();
        if may(KeyRequest::OpenPty) && may(KeyRequest::OpenExec) {
            Access::Control
        } else {
            Access::View
        }
    }
}

/// What an Attach, Resume or GuestJoin brings along (checked already).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof<'a> {
    None,
    /// The token of this session.
    Token,
    /// The token of an invitation: it counts if the session has it and it is open.
    Guest(&'a str),
}

/// What was decided, and what it rests on: who takes that back ends what came from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    pub access: Access,
    pub basis: Option<Basis>,
}

/// What `caller` may do with `session`. Nothing at all: `None`.
pub fn decide(session: &Session, caller: &Caller, proof: Proof<'_>) -> Option<Allowed> {
    // A key past its `expires`.
    caller.permissions.check(KeyRequest::Login, 0).ok()?;
    if caller.identity() == session.identity() {
        return Some(Allowed {
            access: Access::Own,
            basis: None,
        });
    }
    let most = caller.most();
    let mut found: Vec<Allowed> = Vec::new();
    let mut gives = |access: Access, basis: Option<Basis>| {
        found.push(Allowed {
            access: access.min(most),
            basis,
        });
    };
    if caller.name_counts() && caller.username == session.username {
        gives(Access::Control, None);
    }
    match proof {
        Proof::None => {}
        Proof::Token => gives(Access::Control, None),
        Proof::Guest(token) => {
            if let Some(it) = session.invitations.get(token).filter(|i| i.is_open()) {
                let access = if it.control {
                    Access::Control
                } else {
                    Access::View
                };
                gives(access, Some(Basis::Guest(token.to_string())));
            }
        }
    }
    for (principal, access) in &session.grants {
        let is_it = match principal {
            Principal::Key(key) => *key == caller.fingerprint,
            Principal::Name(name) => caller.name_counts() && *name == caller.username,
        };
        if is_it {
            gives(*access, Some(Basis::Grant(principal.clone())));
        }
    }
    // Among equals the first: one that does not rest on a grant.
    found.into_iter().reduce(|best, next| {
        if next.access > best.access {
            next
        } else {
            best
        }
    })
}

/// As `decide`, and what the attachments of the caller's connection give (a guest has nothing else).
pub fn decide_attached(session: &Session, caller: &Caller) -> Option<Access> {
    let decided = decide(session, caller, Proof::None).map(|a| a.access);
    let attached = session
        .attachments
        .iter()
        .filter(|a| caller.conn_id.is_some() && a.conn_id == caller.conn_id)
        .map(|a| {
            if a.mode == "control" {
                Access::Control
            } else {
                Access::View
            }
        })
        .max();
    decided.max(attached)
}

/// What a message from a client needs. An id in it counts only for the connection that it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// `Access` to the session it names (`session_of`; for one that names none, the connection's own id, which is never the id of
    /// a session). Asked before the message is handled; the text is the refusal.
    Session(Access, &'static str),
    /// The session manager decides, under the lock under which it acts.
    InManager,
    /// An invitation or a share names the session: `Access::Own` to that.
    ByToken,
    /// A channel of this connection: `ConnectionContext` has them, nobody else's are found. Whether an attachment may write is
    /// asked in the session manager.
    Channel,
    /// Something else that only this connection has (its gateway, its calls), or nothing at all.
    Connection,
    /// The options of the login's key: `KeyRequest`.
    Key,
    /// The relay's bridges, by connection: only the two ends of one, and only the end whose turn it is.
    Bridge,
    /// Only servers send it, or it belongs to the login: nothing happens, or it is refused.
    NotFromClients,
}

/// The rule for each type of message. There is no other arm: a new type does not compile until somebody has decided.
pub fn rule(t: MsgType) -> Rule {
    use Access::{Control, Own, View};
    use MsgType as M;
    match t {
        M::Rename => Rule::Session(Control, "not authorized to rename this session"),
        M::RecordingExport => {
            Rule::Session(View, "not authorized to export recording for this session")
        }
        M::CommandJournal => {
            Rule::Session(Control, "not authorized to write journal for this session")
        }
        M::SuspendSession | M::RateControl | M::RateWarning => {
            Rule::Session(Control, "not authorized for this session")
        }
        M::GuestInvite => Rule::Session(
            Own,
            "not authorized to create guest tokens for this session",
        ),
        M::ShareSession => Rule::Session(Own, "not authorized to share this session"),
        M::SessionLink => Rule::Session(Control, "not authorized for source session"),
        M::CopilotAttach => Rule::Session(View, "not authorized to attach copilot to this session"),
        M::CopilotSuggest => Rule::Session(View, "not authorized for copilot on this session"),
        M::KeyExchange => Rule::Session(View, "not authorized for key exchange on this session"),
        M::EncryptedFrame => {
            Rule::Session(View, "not authorized for encrypted relay on this session")
        }
        M::Detach => Rule::Session(View, "not authorized to detach from this session"),
        M::Resume => Rule::Session(View, "not authorized to resume this session"),
        // These name no session.
        M::Snapshot | M::EchoAck | M::EchoState | M::TermSync | M::TermDiff => {
            Rule::Session(View, "not authorized")
        }
        M::SessionUnlink => Rule::Session(Control, "not authorized to unlink sessions"),
        M::NodeAnnounce => Rule::Session(Own, "not authorized to announce cluster nodes"),
        M::TerminalConfig => Rule::Session(View, "not authorized to configure terminal"),

        M::Attach
        | M::SessionListRequest
        | M::RestartPty
        | M::GuestJoin
        | M::SessionGrant
        | M::SessionRevoke => Rule::InManager,
        M::GuestRevoke | M::ShareRevoke => Rule::ByToken,

        M::Resize | M::Signal | M::Close | M::SessionData | M::FileChunk => Rule::Channel,

        M::Ping
        | M::Pong
        | M::Presence
        | M::ControlChanged
        | M::Metrics
        | M::MetricsRequest
        | M::Clipboard
        | M::McpCancel
        | M::CopilotDetach
        | M::CompressBegin
        | M::CompressAck
        | M::PolicyEval
        | M::ListTargets
        | M::GatewayClose
        | M::GatewayData
        | M::GatewayCredit
        | M::InputCredit
        | M::InboundAccept
        | M::InboundReject
        | M::ListenClose => Rule::Connection,

        // `PolicyUpdate`: the first key only.
        M::Open
        | M::FileOp
        | M::McpDiscover
        | M::McpCall
        | M::OpenTcp
        | M::OpenUdp
        | M::OpenUnix
        | M::OpenEndpoint
        | M::ResolveDns
        | M::ListenRequest
        | M::ListenUnix
        | M::PolicyUpdate
        | M::AuthorizedKeyAdd
        | M::ReverseRegister
        | M::ReverseList
        | M::ReverseConnect => Rule::Key,

        M::ReverseAccept
        | M::ReverseReject
        | M::ReverseChallenge
        | M::ReverseProof
        | M::ReverseClose
        | M::RelayForward => Rule::Bridge,

        M::Hello
        | M::ServerHello
        | M::Challenge
        | M::AuthMethods
        | M::Auth
        | M::AuthOk
        | M::AuthFail
        | M::OpenOk
        | M::OpenFail
        | M::Exit
        | M::Error
        | M::IdleWarning
        | M::Shutdown
        | M::McpTools
        | M::McpResult
        | M::ReversePeers
        | M::SessionList
        | M::DetachOk
        | M::DetachFail
        | M::GatewayOk
        | M::GatewayFail
        | M::InboundOpen
        | M::DnsResult
        | M::ListenOk
        | M::ListenFail
        | M::NodeRedirect
        | M::FileResult
        | M::PolicyResult
        | M::AuthorizedKeyResult
        | M::ShareOffer
        | M::ShareRequest
        | M::ShareReply
        | M::TargetList => Rule::NotFromClients,
    }
}

/// The session a message names.
pub fn session_of(payload: &Payload) -> Option<&str> {
    Some(match payload {
        Payload::Rename(p) => &p.session_id,
        Payload::RecordingExport(p) => &p.session_id,
        Payload::CommandJournal(p) => &p.session_id,
        Payload::SuspendSession(p) => &p.session_id,
        Payload::RateControl(p) => &p.session_id,
        Payload::RateWarning(p) => &p.session_id,
        Payload::GuestInvite(p) => &p.session_id,
        Payload::ShareSession(p) => &p.session_id,
        Payload::SessionLink(p) => &p.source_session,
        Payload::CopilotAttach(p) => &p.session_id,
        Payload::CopilotSuggest(p) => &p.session_id,
        Payload::KeyExchange(p) => &p.session_id,
        Payload::EncryptedFrame(p) => &p.session_id,
        Payload::Detach(p) => &p.session_id,
        Payload::Resume(p) => &p.session_id,
        _ => return None,
    })
}
