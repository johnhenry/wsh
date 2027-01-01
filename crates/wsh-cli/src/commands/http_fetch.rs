//! `wsh http-fetch --allow RULE [user@]host|URL` -- make the HTTP requests that a wsh host (a page, for example) asks for over the rpc
//! channel `http-fetch`, from this computer, under the rules given (wsh #356). The Rust twin of the npm command `wsh-http-fetch`; the
//! work is in `wsh_client::http_fetch`.
//!
//! Exit status: 0 stopped by a signal, 1 the connection to the host was lost, 2 it could not start.

use std::time::Duration;

use tokio::time::timeout;
use wsh_client::http_fetch::{FetchEvent, FetchOperator, FetchOptions, HTTP_FETCH_PROTOCOL};
use wsh_client::rpc::RpcChannel;
use wsh_client::WshClient;

use crate::commands::common::{connect_client_with, redact_rendezvous, resolve_target};

/// What the command was asked to do.
#[derive(Debug, Clone)]
pub struct Options {
    pub target: String,
    pub port: u16,
    pub transport: Option<String>,
    pub identity: String,
    pub host_key: Option<String>,
    pub timeout: Duration,
    pub quiet: bool,
    pub fetch: FetchOptions,
}

fn note(line: &str) {
    say!("wsh http-fetch: {line}");
}

/// One line for a request that is over: never a path, a header or a body.
fn line(e: &FetchEvent) -> String {
    let method = e.method.as_deref();
    let what = match &e.host {
        None => method.unwrap_or("a request").to_string(),
        Some(h) => {
            let h = if h.contains(':') {
                format!("[{h}]")
            } else {
                h.clone()
            };
            format!("{} {h}:{}", method.unwrap_or("?"), e.port)
        }
    };
    if let Some(why) = e.refused {
        return format!("{what}: refused ({why})");
    }
    let status = e
        .status
        .map_or("no response".to_string(), |s| s.to_string());
    let ended = e
        .ended
        .map_or(String::new(), |why| format!(", ended early ({why})"));
    format!("{what}: {status}, {} bytes{ended}", e.bytes)
}

/// Log in and open the channel, both within the time.
async fn open(opts: &Options) -> Result<(WshClient, RpcChannel, String), String> {
    let resolved = resolve_target(&opts.target, opts.port, opts.transport.as_deref())
        .map_err(|e| format!("{e:#}"))?;
    let url = redact_rendezvous(&resolved.url);
    let (host_key, secs) = (opts.host_key.clone(), opts.timeout.as_secs().max(1));
    let client = connect_client_with(&resolved, &opts.identity, move |c| {
        c.expect_host_key = host_key;
        c.timeout_secs = secs;
    })
    .await
    .map_err(|e| format!("cannot connect to {url}: {e:#}"))?;
    let why = if client.rpc_offer().await.serves(HTTP_FETCH_PROTOCOL) {
        match timeout(opts.timeout, client.open_rpc_values(HTTP_FETCH_PROTOCOL)).await {
            Ok(Ok(channel)) => return Ok((client, channel, url)),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "it did not answer in time".to_string(),
        }
    } else {
        "it does not ask for HTTP requests (it offers no \"http-fetch\" channel)".to_string()
    };
    let _ = client.disconnect().await;
    Err(format!("the host at {url}: {why}"))
}

/// Resolves when the process is told to stop.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut term), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
                _ = hup.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Runs until it is stopped or the host is gone. Gives the exit status.
pub async fn run(opts: Options) -> i32 {
    let operator = match FetchOperator::new(opts.fetch.clone()) {
        Ok(o) => o,
        Err(e) => {
            note(&e);
            return 2;
        }
    };
    let mut stop = std::pin::pin!(stopped());
    let opened = tokio::select! {
        _ = &mut stop => return 0,
        r = open(&opts) => r,
    };
    let (client, channel, url) = match opened {
        Ok(o) => o,
        Err(e) => {
            note(&e);
            return 2;
        }
    };
    note(&format!(
        "ready: {url} may fetch from {}{}",
        opts.fetch.allow.join(", "),
        if opts.fetch.allow_credentials {
            ", with credentials"
        } else {
            ""
        }
    ));
    let quiet = opts.quiet;
    let served = operator.serve(channel, move |e| {
        if !quiet {
            note(&line(&e));
        }
    });
    let code = tokio::select! {
        _ = &mut stop => {
            note("stopped");
            0
        }
        r = served => {
            match r {
                Ok(()) => note("the host closed the channel, or the connection was lost"),
                Err(e) => note(&format!("the connection to the host was lost: {e}")),
            }
            1
        }
    };
    let _ = timeout(Duration::from_secs(1), client.disconnect()).await;
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_says_the_host_and_the_outcome() {
        let e = FetchEvent {
            method: Some("GET".into()),
            host: Some("::1".into()),
            port: 80,
            status: Some(200),
            bytes: 9,
            ..Default::default()
        };
        assert_eq!(line(&e), "GET [::1]:80: 200, 9 bytes");
        let cut = FetchEvent {
            ended: Some("byte-budget"),
            ..e.clone()
        };
        assert_eq!(
            line(&cut),
            "GET [::1]:80: 200, 9 bytes, ended early (byte-budget)"
        );
        let no = FetchEvent {
            refused: Some("bad-url"),
            ..Default::default()
        };
        assert_eq!(line(&no), "a request: refused (bad-url)");
    }
}
