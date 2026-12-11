//! Scripted fake Tor control port for tests.
//!
//! Drives the real `control::connect` against a loopback listener, so tests can
//! script replies, push events and cut the connection with no Tor process.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as SyncMutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

type Responder = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

struct State {
    respond: Responder,
    cookie: PathBuf,
    cookie_hex: String,
    commands: SyncMutex<Vec<String>>,
    conns: Mutex<Vec<Arc<Mutex<OwnedWriteHalf>>>>,
}

impl State {
    /// A script wins over the built-in replies; everything else falls through.
    fn reply(&self, cmd: &str) -> String {
        if let Some(scripted) = (self.respond)(cmd) {
            return scripted;
        }
        if cmd.starts_with("PROTOCOLINFO") {
            format!(
                "250-PROTOCOLINFO 1\n250-AUTH METHODS=COOKIE COOKIEFILE=\"{}\"\n250-VERSION Tor=\"0.4.8.12\"\n250 OK",
                self.cookie.display()
            )
        } else if let Some(sent) = cmd.strip_prefix("AUTHENTICATE ") {
            if sent == self.cookie_hex {
                "250 OK".into()
            } else {
                "515 Authentication failed".into()
            }
        } else if ["SETEVENTS", "SETCONF", "SIGNAL"]
            .iter()
            .any(|c| cmd.starts_with(c))
        {
            "250 OK".into()
        } else {
            "510 Unrecognized command".into()
        }
    }
}

pub struct FakeTor {
    pub addr: String,
    state: Arc<State>,
    dir: PathBuf,
    accept: JoinHandle<()>,
}

impl FakeTor {
    /// Static replies: the first entry whose prefix matches the command wins.
    /// Reply text is raw lines without CRLF, e.g. "250-version=0.4.8.9\n250 OK".
    pub async fn start(replies: &[(&str, &str)]) -> FakeTor {
        let replies: Vec<(String, String)> = replies
            .iter()
            .map(|(cmd, reply)| ((*cmd).to_string(), (*reply).to_string()))
            .collect();
        Self::start_with(move |cmd| {
            replies
                .iter()
                .find(|(prefix, _)| cmd.starts_with(prefix.as_str()))
                .map(|(_, reply)| reply.clone())
        })
        .await
    }

    /// Replies that depend on arguments, such as batched ip-to-country.
    pub async fn start_with(
        respond: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> FakeTor {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("listener address").to_string();

        let dir = temp_path("fake-tor");
        std::fs::create_dir_all(&dir).expect("create cookie directory");
        let cookie = dir.join("control_auth_cookie");
        let bytes = cookie_bytes();
        std::fs::write(&cookie, bytes).expect("write cookie");

        let state = Arc::new(State {
            respond: Box::new(respond),
            cookie,
            cookie_hex: hex::encode(bytes),
            commands: SyncMutex::new(Vec::new()),
            conns: Mutex::new(Vec::new()),
        });

        let accept = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(serve(Arc::clone(&state), socket));
                }
            }
        });

        FakeTor {
            addr,
            state,
            dir,
            accept,
        }
    }

    /// Push a raw event line, e.g. "650 BW 10 20", to every live connection.
    pub async fn event(&self, line: &str) {
        for conn in self.state.conns.lock().await.iter() {
            let _ = conn
                .lock()
                .await
                .write_all(format!("{line}\r\n").as_bytes())
                .await;
        }
    }

    /// Close every live connection. The listener keeps accepting.
    pub async fn hang_up(&self) {
        for conn in self.state.conns.lock().await.drain(..) {
            let _ = conn.lock().await.shutdown().await;
        }
    }

    /// Every command received, in order, across connections.
    pub fn commands(&self) -> Vec<String> {
        self.state.commands.lock().expect("commands lock").clone()
    }
}

impl Drop for FakeTor {
    fn drop(&mut self) {
        self.accept.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn serve(state: Arc<State>, socket: TcpStream) {
    let (read, write) = socket.into_split();
    let write = Arc::new(Mutex::new(write));
    state.conns.lock().await.push(Arc::clone(&write));

    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(command)) = lines.next_line().await {
        state
            .commands
            .lock()
            .expect("commands lock")
            .push(command.clone());
        let reply = state.reply(&command);
        let mut write = write.lock().await;
        for line in reply.split('\n') {
            if write
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

/// A process- and call-unique path under the system temp directory.
fn temp_path(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "oignon-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// 32 bytes that differ per listener, so one test's cookie cannot authenticate
/// against another's. xorshift, because tests need no cryptographic strength.
fn cookie_bytes() -> [u8; 32] {
    let mut x = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_nanos() as u64
        | 1;
    let mut bytes = [0u8; 32];
    for byte in &mut bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = x as u8;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{self, Relay, TorEvent};
    use std::time::Duration;

    /// The handshake order is load-bearing: Tor refuses every command before
    /// AUTHENTICATE, and events emitted before SETEVENTS are lost.
    #[tokio::test]
    async fn handshake_authenticates_then_subscribes() {
        let tor = FakeTor::start(&[]).await;
        let (_control, _events) = control::connect(&tor.addr).await.expect("connect");

        let log = tor.commands();
        assert_eq!(log[0], "PROTOCOLINFO 1");
        // The fake rejects any other hex with 515, so a successful connect
        // proves this is the cookie it wrote.
        let hex = log[1]
            .strip_prefix("AUTHENTICATE ")
            .unwrap_or_else(|| panic!("second command was {}", log[1]));
        assert_eq!(hex.len(), 64, "32 cookie bytes, hex encoded: {hex}");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {hex}");
        assert!(log[2].starts_with("SETEVENTS "), "third was {}", log[2]);
    }

    #[tokio::test]
    async fn pushed_event_reaches_the_client_parsed() {
        let tor = FakeTor::start(&[]).await;
        let (_control, mut events) = control::connect(&tor.addr).await.expect("connect");

        tor.event("650 BW 10 20").await;

        assert_eq!(
            events.recv().await,
            Some(TorEvent::Bw {
                read: 10,
                written: 20
            })
        );
    }

    /// The main loop detects a dead Tor by the event receiver closing, so a
    /// hang-up must reach the client as end-of-stream, not silence.
    #[tokio::test]
    async fn hang_up_closes_the_event_stream() {
        let tor = FakeTor::start(&[]).await;
        let (_control, mut events) = control::connect(&tor.addr).await.expect("connect");

        tor.hang_up().await;

        let closed = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the stream must close, not stall");
        assert_eq!(closed, None);
    }

    /// oi reconnects after Tor restarts, so the listener must survive a hang-up.
    #[tokio::test]
    async fn reconnect_after_hang_up_succeeds() {
        let tor = FakeTor::start(&[]).await;
        let (_control, _events) = control::connect(&tor.addr).await.expect("first connect");
        tor.hang_up().await;

        let (_control, _events) = control::connect(&tor.addr).await.expect("second connect");

        let log = tor.commands();
        assert_eq!(log.len(), 6, "both handshakes are logged: {log:?}");
        assert_eq!(log[3], "PROTOCOLINFO 1");
    }

    #[tokio::test]
    async fn scripted_getinfo_drives_relay_info() {
        let tor = FakeTor::start_with(|cmd| {
            if let Some(fp) = cmd.strip_prefix("GETINFO ns/id/") {
                Some(format!(
                    "250+ns/id/{fp}=\nr tornado {fp} BBB 2026-07-10 00:00:00 5.6.7.8 9001 0\n.\n250 OK"
                ))
            } else {
                cmd.strip_prefix("GETINFO ip-to-country/")
                    .map(|ip| format!("250-ip-to-country/{ip}=de\n250 OK"))
            }
        })
        .await;
        let (mut control, _events) = control::connect(&tor.addr).await.expect("connect");

        let relay = control.relay_info("AAAA").await.expect("relay info");

        assert_eq!(
            relay,
            Relay {
                nick: "tornado".into(),
                ip: "5.6.7.8".into(),
                country: "de".into(),
            }
        );
    }

    /// A stale cookie — Tor restarted and rewrote the file — must fail the
    /// connect, not leave an unauthenticated connection that looks healthy.
    #[tokio::test]
    async fn wrong_cookie_is_refused_with_515() {
        let decoy = temp_path("decoy-cookie");
        std::fs::write(&decoy, [0u8; 32]).expect("write decoy cookie");
        let script = format!(
            "250-AUTH METHODS=COOKIE COOKIEFILE=\"{}\"\n250 OK",
            decoy.display()
        );
        let tor = FakeTor::start(&[("PROTOCOLINFO", &script)]).await;

        let Err(error) = control::connect(&tor.addr).await else {
            panic!("connect must fail on a stale cookie");
        };

        assert!(
            format!("{error:#}").contains("515"),
            "expected a 515 in the chain, got: {error:#}"
        );
        let _ = std::fs::remove_file(&decoy);
    }
}
