use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::mpsc;

/// A complete control-protocol reply. `code` 650 means an asynchronous event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    pub fn is_event(&self) -> bool {
        self.code == 650
    }

    pub fn ok(&self) -> bool {
        self.code < 400
    }
}

/// Accumulates lines until a reply completes.
///
/// Sequential by design: Tor never interleaves an event inside a reply.
#[derive(Default)]
pub struct Framer {
    lines: Vec<String>,
    /// `Some((header, data_lines))` while inside a `250+` block.
    data: Option<(String, Vec<String>)>,
}

impl Framer {
    /// Feed one line with its CRLF already stripped.
    /// Returns `Some` exactly when a reply has completed.
    pub fn push(&mut self, line: &str) -> Option<Reply> {
        if self.data.is_some() {
            if line == "." {
                let (header, buf) = self.data.take().expect("checked is_some");
                self.lines.push(format!("{header}{}", buf.join("\n")));
            } else {
                let (_, buf) = self.data.as_mut().expect("checked is_some");
                // Dot-stuffing: a data line starting with '.' arrives doubled.
                buf.push(line.strip_prefix('.').unwrap_or(line).to_string());
            }
            return None;
        }

        if line.len() < 4 {
            return None;
        }
        // `get` not indexing: byte 3 may fall inside a multi-byte char, which
        // would panic on a slice; `get` returns None and we drop the line.
        let code: u16 = line.get(..3)?.parse().ok()?;
        let sep = line.as_bytes()[3] as char;
        let rest = &line[4..];

        match sep {
            '-' => {
                self.lines.push(rest.to_string());
                None
            }
            '+' => {
                self.data = Some((rest.to_string(), Vec::new()));
                None
            }
            ' ' => {
                self.lines.push(rest.to_string());
                Some(Reply {
                    code,
                    lines: std::mem::take(&mut self.lines),
                })
            }
            _ => None,
        }
    }
}

/// Pull the cookie file path out of a `PROTOCOLINFO` reply's `AUTH` line.
/// Returns `None` when Tor offers no cookie authentication.
pub fn parse_cookie_file(lines: &[String]) -> Option<PathBuf> {
    let line = lines.iter().find(|l| l.starts_with("AUTH "))?;
    let (_, quoted) = line.split_once("COOKIEFILE=\"")?;
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(PathBuf::from(out)),
            '\\' => out.push(chars.next()?),
            _ => out.push(c),
        }
    }
    None
}

/// Parse a `GETCONF ExitNodes` reply into the configured exit countries.
///
/// A set value comes back as `ExitNodes={de}` (braces per entry, commas
/// between); an unset key comes back bare, without `=`.
pub fn parse_exit_conf(lines: &[String]) -> Option<String> {
    let v: String = lines
        .iter()
        .find_map(|l| l.strip_prefix("ExitNodes="))?
        .chars()
        .filter(|c| !matches!(c, '{' | '}'))
        .collect();
    (!v.is_empty()).then_some(v)
}

/// One relay in a circuit path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub fp: String,
    pub nick: String,
}

/// The asynchronous events oignon subscribes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorEvent {
    Bw {
        read: u64,
        written: u64,
    },
    Circ {
        id: u32,
        status: String,
        path: Vec<Hop>,
        /// Whether user streams can leave through this circuit: `PURPOSE`
        /// GENERAL or any CONFLUX_*, and not built `IS_INTERNAL` or as a
        /// `ONEHOP_TUNNEL`. Internal, directory and timeout-measurement
        /// circuits end at relays no user traffic exits through.
        exit_traffic: bool,
    },
    Stream {
        id: u32,
        status: String,
        circ: u32,
        target: String,
    },
    /// Tor's bootstrap progress, from a `STATUS_CLIENT` notice or from
    /// `GETINFO status/bootstrap-phase`.
    Bootstrap {
        progress: u8,
        summary: String,
    },
}

/// Parse the payload of a `650` line (the code and separator already stripped).
pub fn parse_event(line: &str) -> Option<TorEvent> {
    let mut it = line.split(' ');
    match it.next()? {
        "BW" => Some(TorEvent::Bw {
            read: it.next()?.parse().ok()?,
            written: it.next()?.parse().ok()?,
        }),
        "CIRC" => {
            let id = it.next()?.parse().ok()?;
            let status = it.next()?.to_string();
            // The path is optional: LAUNCHED has none, and the next token is
            // then a `KEY=VALUE` argument. A path token always starts with '$'.
            let rest: Vec<&str> = it.collect();
            let (path, args) = match rest.split_first() {
                Some((tok, args)) if tok.starts_with('$') => (parse_path(tok), args),
                _ => (Vec::new(), rest.as_slice()),
            };
            let internal = args
                .iter()
                .filter_map(|a| a.strip_prefix("BUILD_FLAGS="))
                .flat_map(|flags| flags.split(','))
                .any(|flag| matches!(flag, "IS_INTERNAL" | "ONEHOP_TUNNEL"));
            // No PURPOSE means a Tor too old to say; keep treating it as general.
            // Conflux legs are built CONFLUX_UNLINKED and only become LINKED
            // through a CIRC_MINOR event we don't subscribe to, so accept both.
            let exit_traffic = !internal
                && args
                    .iter()
                    .find_map(|a| a.strip_prefix("PURPOSE="))
                    .is_none_or(|p| p == "GENERAL" || p.starts_with("CONFLUX_"));
            Some(TorEvent::Circ {
                id,
                status,
                path,
                exit_traffic,
            })
        }
        "STREAM" => Some(TorEvent::Stream {
            id: it.next()?.parse().ok()?,
            status: it.next()?.to_string(),
            circ: it.next()?.parse().ok()?,
            target: it.next()?.to_string(),
        }),
        // `STATUS_CLIENT <severity> <action> [args]`. Only BOOTSTRAP is
        // rendered; CIRCUIT_ESTABLISHED and friends are noise here.
        "STATUS_CLIENT" => {
            let args = line
                .split_once(' ')
                .and_then(|(_, rest)| rest.split_once(' '))
                .and_then(|(_severity, rest)| rest.strip_prefix("BOOTSTRAP "))?;
            Some(TorEvent::Bootstrap {
                progress: arg(args, "PROGRESS=")?.parse().ok()?,
                summary: arg(args, "SUMMARY=").unwrap_or_default().to_string(),
            })
        }
        _ => None,
    }
}

/// Convert a `GETINFO circuit-status` reply body into synthetic CIRC
/// events, for seeding circuits that predate our event subscription —
/// their real CIRC events fired before we attached and will never arrive.
pub fn parse_circuit_status(lines: &[String]) -> Vec<TorEvent> {
    lines
        .iter()
        .flat_map(|l| l.lines())
        .filter_map(|raw| {
            let line = raw.strip_prefix("circuit-status=").unwrap_or(raw);
            parse_event(&format!("CIRC {line}"))
        })
        .collect()
}

/// Seed bootstrap progress from `GETINFO status/bootstrap-phase`, whose
/// value is a `STATUS_CLIENT` payload minus the keyword. Events that fired
/// before our subscription are gone, so attaching mid-bootstrap needs this.
pub fn parse_bootstrap_phase(lines: &[String]) -> Option<TorEvent> {
    value_of(lines, "status/bootstrap-phase=")
        .and_then(|rest| parse_event(&format!("STATUS_CLIENT {rest}")))
}

/// The `GETINFO status/version/current` word, when it means the running Tor
/// is behind the recommended list. `new` and `experimental` are ahead of it,
/// and `unknown` means Tor has no consensus to judge against.
pub fn parse_version_warning(lines: &[String]) -> Option<String> {
    let status = value_of(lines, "status/version/current=")?;
    matches!(status, "old" | "unrecommended" | "obsolete").then(|| status.to_string())
}

/// First `key=value` line of a reply body, which the framer may have folded
/// into one string with embedded newlines.
fn value_of<'a>(lines: &'a [String], key: &str) -> Option<&'a str> {
    lines
        .iter()
        .flat_map(|l| l.lines())
        .find_map(|l| l.strip_prefix(key))
}

/// Value of `KEY=` in an event's argument list. Tor quotes values holding
/// spaces, as `SUMMARY` always does.
// ponytail: a `\"` inside a quoted value would truncate it; Tor's bootstrap
// summaries carry no quotes. Reuse `parse_cookie_file`'s unescaping if one does.
fn arg<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    let at = args
        .match_indices(key)
        .find(|(i, _)| *i == 0 || args.as_bytes()[i - 1] == b' ')?
        .0;
    let value = &args[at + key.len()..];
    Some(match value.strip_prefix('"') {
        Some(quoted) => &quoted[..quoted.find('"').unwrap_or(quoted.len())],
        None => value.split(' ').next().unwrap_or(value),
    })
}

fn parse_path(tok: &str) -> Vec<Hop> {
    tok.split(',')
        .filter_map(|entry| {
            let entry = entry.strip_prefix('$')?;
            let (fp, nick) = entry.split_once(['~', '=']).unwrap_or((entry, ""));
            Some(Hop {
                fp: fp.to_string(),
                nick: nick.to_string(),
            })
        })
        .collect()
}

pub const CONTROL_ADDR: &str = "127.0.0.1:9051";

/// Tor answers control commands in milliseconds. Ten seconds means the
/// connection is blackholed, not slow.
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// An authenticated control connection. Commands are issued one at a time.
pub struct Control {
    write: OwnedWriteHalf,
    replies: mpsc::Receiver<Reply>,
    dead: bool,
}

/// Connect, authenticate via the cookie file, and subscribe to the events.
pub async fn connect(addr: &str) -> Result<(Control, mpsc::Receiver<TorEvent>)> {
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to Tor control port at {addr}"))?;
    let (read, write) = stream.into_split();

    let (reply_tx, replies) = mpsc::channel(16);
    let (event_tx, events) = mpsc::channel(1024);
    let reader = tokio::spawn(reader_task(read, reply_tx, event_tx));

    let mut control = Control {
        write,
        replies,
        dead: false,
    };

    // The reader task owns the read half. If the handshake fails we must abort
    // it, or a retrying caller leaks a task and a socket per attempt.
    match handshake(&mut control).await {
        Ok(()) => Ok((control, events)),
        Err(error) => {
            reader.abort();
            Err(error)
        }
    }
}

/// Authenticate with the cookie and subscribe to the events we render.
async fn handshake(control: &mut Control) -> Result<()> {
    let info = control.cmd("PROTOCOLINFO 1").await?;
    let cookie_path = parse_cookie_file(&info.lines)
        .context("Tor offers no cookie authentication; add `CookieAuthentication 1` to torrc")?;
    let cookie = std::fs::read(&cookie_path)
        .with_context(|| format!("reading control cookie at {}", cookie_path.display()))?;

    control
        .cmd(&format!("AUTHENTICATE {}", hex::encode(cookie)))
        .await
        .context("authenticating to the control port")?;
    control
        .cmd("SETEVENTS BW CIRC STREAM STATUS_CLIENT")
        .await?;
    Ok(())
}

impl Control {
    /// Send a command and await its reply. Non-2xx replies are errors.
    ///
    /// A timeout or I/O failure poisons the connection: the command may already
    /// have reached Tor, so its late reply would desynchronise the next `cmd`.
    /// A poisoned `Control` must be dropped and replaced, not reused.
    pub async fn cmd(&mut self, command: &str) -> Result<Reply> {
        if self.dead {
            bail!("control connection closed");
        }
        if let Err(error) = self
            .write
            .write_all(format!("{command}\r\n").as_bytes())
            .await
        {
            self.dead = true;
            return Err(error).context("control connection closed");
        }
        let reply = match tokio::time::timeout(CMD_TIMEOUT, self.replies.recv()).await {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                self.dead = true;
                bail!("control connection closed");
            }
            Err(_) => {
                self.dead = true;
                bail!("control connection closed: `{command}` timed out after {CMD_TIMEOUT:?}");
            }
        };
        if !reply.ok() {
            bail!("{} {}", reply.code, reply.lines.join(" "));
        }
        Ok(reply)
    }

    /// Look up a relay's nickname, IP and country from its fingerprint.
    ///
    /// `GETINFO ns/id/<fp>` returns a consensus entry whose `r` line carries the
    /// IP; `GETINFO ip-to-country/<ip>` maps it using the GeoIP database Tor ships.
    pub async fn relay_info(&mut self, fp: &str) -> Result<Relay> {
        let reply = self.cmd(&format!("GETINFO ns/id/{fp}")).await?;
        let body = reply
            .lines
            .first()
            .and_then(|l| l.split_once('='))
            .map(|(_, v)| v)
            .context("empty ns/id reply")?;
        let r_line = body
            .lines()
            .find(|l| l.starts_with("r "))
            .context("no `r` line in consensus entry")?;
        // r <nick> <identity> <digest> <date> <time> <ip> <orport> <dirport>
        let fields: Vec<&str> = r_line.split(' ').collect();
        let nick = fields.get(1).context("no nickname")?.to_string();
        let ip = fields.get(6).context("no address")?.to_string();

        let country = self
            .cmd(&format!("GETINFO ip-to-country/{ip}"))
            .await
            .ok()
            .and_then(|r| {
                r.lines
                    .first()
                    .and_then(|l| l.split_once('='))
                    .map(|(_, v)| v.to_string())
            })
            .unwrap_or_else(|| "??".to_string());

        Ok(Relay { nick, ip, country })
    }
}

/// Cached per-relay identity. The same guard appears in every circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub nick: String,
    pub ip: String,
    pub country: String,
}

/// One relay from a `GETINFO ns/all` consensus dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsRelay {
    pub fp: String,
    pub nick: String,
    pub ip: String,
    /// Flagged `Exit` and not `BadExit`, so Tor may leave through it.
    pub exit: bool,
}

/// A consensus-wide view: every relay's identity, and the exits per country.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Relay cache entries, keyed by uppercase hex fingerprint.
    pub relays: HashMap<String, Relay>,
    /// Running exits, minus `BadExit`, per country code.
    pub exit_counts: BTreeMap<String, usize>,
    pub exits: usize,
    /// Tor answered `ip-to-country` with `551`: it has no GeoIP database, so
    /// no country code matches any relay at all.
    pub no_geoip: bool,
    pub took: Duration,
}

/// Keys per batched `GETINFO`. Tor's control line limit is unmeasured.
const IP_BATCH: usize = 500;

/// Take a consensus-wide snapshot on its own control connection.
///
/// Kept off the render loop: `ns/all` is megabytes and the country lookups
/// run to thousands of keys.
pub async fn snapshot(addr: &str) -> Result<Snapshot> {
    let started = std::time::Instant::now();
    // `_events` must live to the end: `reader_task` stops once its event
    // receiver drops, and the replies would stop with it.
    let (mut control, _events) = connect(addr).await?;

    let reply = control.cmd("GETINFO ns/all").await?;
    let body = reply
        .lines
        .first()
        .and_then(|l| l.split_once('='))
        .map(|(_, v)| v)
        .context("empty ns/all reply")?;
    let relays = parse_ns_all(body);

    // Relays share addresses, and a repeated key would only waste line budget.
    let mut addresses: Vec<&str> = relays.iter().map(|r| r.ip.as_str()).collect();
    addresses.sort_unstable();
    addresses.dedup();

    let mut countries: HashMap<String, String> = HashMap::with_capacity(addresses.len());
    let mut no_geoip = false;
    for batch in addresses.chunks(IP_BATCH) {
        let mut command = String::from("GETINFO");
        for ip in batch {
            command.push_str(" ip-to-country/");
            command.push_str(ip);
        }
        match control.cmd(&command).await {
            Ok(reply) => {
                for line in &reply.lines {
                    if let Some((key, cc)) = line.split_once('=')
                        && let Some(ip) = key.strip_prefix("ip-to-country/")
                    {
                        countries.insert(ip.to_string(), cc.to_string());
                    }
                }
            }
            // No GeoIP database: every later batch would fail the same way,
            // and no country code would match a relay either.
            Err(error) if error.to_string().starts_with("551") => {
                no_geoip = true;
                break;
            }
            Err(error) => return Err(error),
        }
    }

    let mut exit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut exits = 0;
    let mut cache = HashMap::with_capacity(relays.len());
    for relay in relays {
        let country = countries
            .get(&relay.ip)
            .cloned()
            .unwrap_or_else(|| "??".to_string());
        if relay.exit {
            exits += 1;
            *exit_counts.entry(country.clone()).or_insert(0) += 1;
        }
        cache.insert(
            relay.fp,
            Relay {
                nick: relay.nick,
                ip: relay.ip,
                country,
            },
        );
    }

    Ok(Snapshot {
        relays: cache,
        exit_counts,
        exits,
        no_geoip,
        took: started.elapsed(),
    })
}

/// Parse a `GETINFO ns/all` body: one `r` line per relay, each followed by an
/// `s` line of flags.
///
/// `r <nick> <identity> <digest> <date> <time> <ip> <orport> <dirport>`.
pub fn parse_ns_all(body: &str) -> Vec<NsRelay> {
    let mut out: Vec<NsRelay> = Vec::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("r ") {
            let fields: Vec<&str> = rest.split(' ').collect();
            let (Some(nick), Some(identity), Some(ip)) =
                (fields.first(), fields.get(1), fields.get(5))
            else {
                continue;
            };
            let Some(fp) = fp_to_hex(identity) else {
                continue;
            };
            out.push(NsRelay {
                fp,
                nick: (*nick).to_string(),
                ip: (*ip).to_string(),
                exit: false,
            });
        } else if let Some(flags) = line.strip_prefix("s ")
            && let Some(relay) = out.last_mut()
        {
            relay.exit =
                flags.split(' ').any(|f| f == "Exit") && !flags.split(' ').any(|f| f == "BadExit");
        }
    }
    out
}

/// Decode a consensus identity — unpadded base64 — into the uppercase hex
/// that CIRC events carry, so the two name the same relay.
pub fn fp_to_hex(identity: &str) -> Option<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(20);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in identity.bytes() {
        acc = (acc << 6) | ALPHABET.iter().position(|a| *a == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    (!bytes.is_empty()).then(|| hex::encode_upper(bytes))
}

/// Owns the read half. Splits events from replies until the socket dies.
async fn reader_task(
    read: tokio::net::tcp::OwnedReadHalf,
    reply_tx: mpsc::Sender<Reply>,
    event_tx: mpsc::Sender<TorEvent>,
) {
    let mut lines = BufReader::new(read).lines();
    let mut framer = Framer::default();
    while let Ok(Some(line)) = lines.next_line().await {
        let Some(reply) = framer.push(&line) else {
            continue;
        };
        if reply.is_event() {
            let Some(event) = reply.lines.first().and_then(|l| parse_event(l)) else {
                continue;
            };
            if event_tx.send(event).await.is_err() {
                break;
            }
        } else if reply_tx.send(reply).await.is_err() {
            break;
        }
    }
    // Dropping both senders closes the channels. `cmd` then fails with
    // "control connection closed", and the main loop shows the disconnect.
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A blackholed connection — Tor accepts the command and never replies —
    /// must time out rather than wedge the caller forever, and must poison the
    /// connection so a late reply cannot be mistaken for the next command's.
    #[tokio::test(start_paused = true)]
    async fn cmd_times_out_and_poisons_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (_read, write) = stream.into_split();
        // Held open deliberately: dropping it would close the channel and test
        // the `Ok(None)` branch instead of the timeout.
        let (_reply_tx, replies) = mpsc::channel(16);
        let mut control = Control {
            write,
            replies,
            dead: false,
        };

        let error = control
            .cmd("GETINFO version")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("timed out"), "got: {error}");
        assert!(
            error.contains("control connection closed"),
            "the main loop matches on this substring: {error}"
        );

        // Poisoned: the second command must be refused up front, not sent and
        // timed out again. Absence of "timed out" is what proves `dead` is set.
        let error = control
            .cmd("GETINFO version")
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error, "control connection closed",
            "poisoning must short-circuit"
        );
    }

    #[test]
    fn single_line_reply() {
        let mut f = Framer::default();
        assert_eq!(
            f.push("250 OK"),
            Some(Reply {
                code: 250,
                lines: vec!["OK".into()]
            })
        );
    }

    #[test]
    fn continuation_lines_accumulate() {
        let mut f = Framer::default();
        assert_eq!(f.push("250-version=0.4.9.11"), None);
        assert_eq!(
            f.push("250 OK"),
            Some(Reply {
                code: 250,
                lines: vec!["version=0.4.9.11".into(), "OK".into()]
            })
        );
    }

    #[test]
    fn multiline_block_unstuffs_dots_and_ends_on_lone_dot() {
        let mut f = Framer::default();
        assert_eq!(f.push("250+ns/id/AAA="), None);
        assert_eq!(
            f.push("r guard AAA BBB 2026-07-10 00:00:00 1.2.3.4 9001 0"),
            None
        );
        assert_eq!(f.push("..leading dot was stuffed"), None);
        assert_eq!(f.push("."), None);
        let reply = f.push("250 OK").expect("reply completes");
        assert_eq!(
            reply.lines[0],
            "ns/id/AAA=r guard AAA BBB 2026-07-10 00:00:00 1.2.3.4 9001 0\n.leading dot was stuffed"
        );
    }

    #[test]
    fn event_before_reply_frames_separately() {
        let mut f = Framer::default();
        let ev = f
            .push("650 BW 1024 2048")
            .expect("event completes immediately");
        assert!(ev.is_event());
        let reply = f.push("250 OK").expect("reply is unaffected by the event");
        assert_eq!(reply.code, 250);
        assert!(!reply.is_event());
    }

    /// A status line whose byte 3 falls inside a multi-byte character must be
    /// rejected, not panic. `é` occupies bytes 2..4 of "25é OK".
    #[test]
    fn non_ascii_status_line_is_rejected_not_panicking() {
        let mut f = Framer::default();
        assert_eq!(f.push("25é OK"), None);
    }

    #[test]
    fn error_replies_are_not_ok() {
        let mut f = Framer::default();
        let r = f.push("515 Authentication failed").unwrap();
        assert!(!r.ok());
    }

    #[test]
    fn cookie_path_is_extracted_from_auth_line() {
        let lines = vec![
            "PROTOCOLINFO 1".to_string(),
            r#"AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/Users/adam/.tor/control_auth_cookie""#
                .to_string(),
            "VERSION Tor=\"0.4.9.11\"".to_string(),
            "OK".to_string(),
        ];
        assert_eq!(
            parse_cookie_file(&lines),
            Some(PathBuf::from("/Users/adam/.tor/control_auth_cookie"))
        );
    }

    #[test]
    fn cookie_path_handles_spaces_and_escapes() {
        let lines = vec![
            r#"AUTH METHODS=COOKIE COOKIEFILE="/Users/adam/Application Support/tor/a\"b""#
                .to_string(),
        ];
        assert_eq!(
            parse_cookie_file(&lines),
            Some(PathBuf::from(r#"/Users/adam/Application Support/tor/a"b"#))
        );
    }

    #[test]
    fn cookie_path_absent_when_auth_is_null() {
        let lines = vec!["AUTH METHODS=NULL".to_string()];
        assert_eq!(parse_cookie_file(&lines), None);
    }

    #[test]
    fn exit_conf_with_country() {
        let lines = vec!["ExitNodes={de}".to_string()];
        assert_eq!(parse_exit_conf(&lines), Some("de".into()));
    }

    /// An unset key comes back bare, without `=` — that is "no exit
    /// configured", not an empty country.
    #[test]
    fn exit_conf_unset_key_is_none() {
        let lines = vec!["ExitNodes".to_string()];
        assert_eq!(parse_exit_conf(&lines), None);
    }

    #[test]
    fn exit_conf_multiple_countries_join_with_comma() {
        let lines = vec!["ExitNodes={de},{ch}".to_string()];
        assert_eq!(parse_exit_conf(&lines), Some("de,ch".into()));
    }

    #[test]
    fn parses_bw_event() {
        assert_eq!(
            parse_event("BW 1024 2048"),
            Some(TorEvent::Bw {
                read: 1024,
                written: 2048
            })
        );
    }

    #[test]
    fn parses_circ_event_with_full_path() {
        let ev = parse_event("CIRC 5 BUILT $AAA~guard,$BBB~mid,$CCC=exit PURPOSE=GENERAL").unwrap();
        assert_eq!(
            ev,
            TorEvent::Circ {
                exit_traffic: true,
                id: 5,
                status: "BUILT".into(),
                path: vec![
                    Hop {
                        fp: "AAA".into(),
                        nick: "guard".into()
                    },
                    Hop {
                        fp: "BBB".into(),
                        nick: "mid".into()
                    },
                    Hop {
                        fp: "CCC".into(),
                        nick: "exit".into()
                    },
                ],
            }
        );
    }

    /// Tor omits the nickname for an unnamed relay, so a bare `$FINGERPRINT`
    /// entry is legitimate and must yield an empty nick rather than being
    /// dropped — dropping it would silently shorten the circuit path.
    #[test]
    fn parses_circ_path_entry_without_a_nickname() {
        let ev = parse_event("CIRC 5 BUILT $AAA,$BBB~mid PURPOSE=GENERAL").unwrap();
        assert_eq!(
            ev,
            TorEvent::Circ {
                exit_traffic: true,
                id: 5,
                status: "BUILT".into(),
                path: vec![
                    Hop {
                        fp: "AAA".into(),
                        nick: String::new()
                    },
                    Hop {
                        fp: "BBB".into(),
                        nick: "mid".into()
                    },
                ],
            }
        );
    }

    #[test]
    fn parses_circ_event_without_path() {
        assert_eq!(
            parse_event("CIRC 7 LAUNCHED PURPOSE=GENERAL"),
            Some(TorEvent::Circ {
                exit_traffic: true,
                id: 7,
                status: "LAUNCHED".into(),
                path: vec![]
            })
        );
    }

    /// Internal, one-hop and timeout-measurement circuits end at relays no
    /// user stream leaves through; taking one as the exit showed a French
    /// relay while traffic left through Germany.
    #[test]
    fn circ_event_marks_circuits_user_traffic_cannot_leave_through() {
        let exit_traffic = |line: &str| match parse_event(line) {
            Some(TorEvent::Circ { exit_traffic, .. }) => exit_traffic,
            other => panic!("not a CIRC event: {other:?}"),
        };
        assert!(exit_traffic(
            "CIRC 1 BUILT $AAA~a,$BBB~b BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL"
        ));
        assert!(exit_traffic(
            "CIRC 2 BUILT $AAA~a,$BBB~b PURPOSE=CONFLUX_LINKED"
        ));
        assert!(exit_traffic(
            "CIRC 8 BUILT $AAA~a,$BBB~b PURPOSE=CONFLUX_UNLINKED"
        ));
        assert!(!exit_traffic(
            "CIRC 3 BUILT $AAA~a,$BBB~b BUILD_FLAGS=IS_INTERNAL,NEED_CAPACITY PURPOSE=GENERAL"
        ));
        assert!(!exit_traffic(
            "CIRC 4 BUILT $AAA~a BUILD_FLAGS=ONEHOP_TUNNEL PURPOSE=GENERAL"
        ));
        assert!(!exit_traffic(
            "CIRC 5 BUILT $AAA~a,$BBB~b PURPOSE=MEASURE_TIMEOUT"
        ));
        assert!(!exit_traffic(
            "CIRC 6 BUILT $AAA~a,$BBB~b PURPOSE=HS_VANGUARDS"
        ));
        // With no path, the first argument must still be read.
        assert!(!exit_traffic(
            "CIRC 7 LAUNCHED BUILD_FLAGS=IS_INTERNAL PURPOSE=GENERAL"
        ));
    }

    #[test]
    fn parses_stream_event() {
        assert_eq!(
            parse_event("STREAM 12 SUCCEEDED 5 example.com:443"),
            Some(TorEvent::Stream {
                id: 12,
                status: "SUCCEEDED".into(),
                circ: 5,
                target: "example.com:443".into(),
            })
        );
    }

    /// The framer folds a `250+circuit-status=` block into one line with
    /// embedded newlines; the trailing `OK` line must not become a circuit.
    #[test]
    fn circuit_status_reply_seeds_circ_events() {
        let lines = vec![
            "circuit-status=\n197 BUILT $AAA~guard,$BBB~exit PURPOSE=GENERAL\n85 BUILT $CCC~g2,$DDD~e2 PURPOSE=GENERAL".to_string(),
            "OK".to_string(),
        ];
        let events = parse_circuit_status(&lines);
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[0], TorEvent::Circ { id: 197, .. }));
        assert!(matches!(&events[1], TorEvent::Circ { id: 85, .. }));
    }

    #[test]
    fn empty_circuit_status_seeds_nothing() {
        let lines = vec!["circuit-status=".to_string(), "OK".to_string()];
        assert!(parse_circuit_status(&lines).is_empty());
    }

    #[test]
    fn ignores_unknown_events() {
        assert_eq!(parse_event("NOTICE something happened"), None);
    }

    /// Tor quotes `SUMMARY`, and the summary holds spaces — splitting on
    /// spaces would truncate the header text to one word.
    #[test]
    fn parses_bootstrap_event_with_a_quoted_summary() {
        assert_eq!(
            parse_event(
                r#"STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY="Loading relay descriptors""#
            ),
            Some(TorEvent::Bootstrap {
                progress: 45,
                summary: "Loading relay descriptors".into(),
            })
        );
    }

    /// STATUS_CLIENT carries far more than bootstrap; anything else must be
    /// dropped rather than parsed into a bogus progress.
    #[test]
    fn ignores_non_bootstrap_status_client_notices() {
        assert_eq!(
            parse_event("STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED"),
            None
        );
        assert_eq!(
            parse_event("STATUS_CLIENT WARN DANGEROUS_PORT PORT=23 RESULT=REJECT"),
            None
        );
    }

    #[test]
    fn bootstrap_phase_reply_seeds_progress() {
        let lines = vec![
            r#"status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""#
                .to_string(),
            "OK".to_string(),
        ];
        assert_eq!(
            parse_bootstrap_phase(&lines),
            Some(TorEvent::Bootstrap {
                progress: 100,
                summary: "Done".into(),
            })
        );
    }

    /// Only versions behind the consensus warrant a warning: a `new` build is
    /// ahead of the recommended list, not out of date.
    #[test]
    fn version_warning_only_for_outdated_builds() {
        let status = |word: &str| {
            parse_version_warning(&[format!("status/version/current={word}"), "OK".into()])
        };
        assert_eq!(status("obsolete").as_deref(), Some("obsolete"));
        assert_eq!(status("old").as_deref(), Some("old"));
        assert_eq!(status("unrecommended").as_deref(), Some("unrecommended"));
        assert_eq!(status("recommended"), None);
        assert_eq!(status("new"), None);
        assert_eq!(status("experimental"), None);
        assert_eq!(status("unknown"), None);
    }

    /// A `BadExit` relay carries the `Exit` flag but Tor will not exit
    /// through it, so counting it would promise exits a country lacks.
    #[test]
    fn ns_all_counts_only_usable_exits() {
        let body = concat!(
            "r goodexit AAoQ1DAR6kkoo19hBAX5K0QztNw CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 185.220.101.1 9001 0\n",
            "s Exit Fast Running Stable Valid\n",
            "w Bandwidth=56000\n",
            "p accept 1-65535\n",
            "r badexit TykSJXSBkUPyGyn+5rxBuzIbWBk CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 185.220.101.2 9001 0\n",
            "s BadExit Exit Fast Running Stable Valid\n",
            "r middleonly 9YLZH8tqrNMnJRKKI1HeQQOJSZk CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 185.220.101.3 9001 0\n",
            "s Fast Guard Running Stable Valid\n",
        );

        let relays = parse_ns_all(body);

        assert_eq!(relays.len(), 3);
        assert_eq!(relays[0].nick, "goodexit");
        assert_eq!(relays[0].ip, "185.220.101.1");
        assert!(relays[0].exit);
        assert!(!relays[1].exit, "BadExit cannot carry exit traffic");
        assert!(!relays[2].exit);
    }

    /// The consensus names a relay in base64 and CIRC events in hex. Get the
    /// decoding wrong and every circuit hop stays unresolved.
    #[test]
    fn consensus_identity_decodes_to_the_circuit_fingerprint() {
        assert_eq!(
            fp_to_hex("lpXfw1/+uGEym58asExGOXAgzjE").as_deref(),
            Some("9695DFC35FFEB861329B9F1AB04C46397020CE31"),
        );
        assert_eq!(fp_to_hex("not base64!"), None);
    }

    /// Thousands of relays must not become thousands of round trips, and each
    /// country's count must follow its own relays' addresses.
    #[tokio::test]
    async fn snapshot_batches_country_lookups_and_counts_per_country() {
        const RELAYS: usize = 501;
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        // Every relay is an exit, so the counts must add up to all of them.
        let mut body = String::new();
        for i in 0..RELAYS {
            // Distinct per relay: the cache is keyed by fingerprint.
            let identity: String = (0..27)
                .map(|k| match k {
                    0 => ALPHABET[i % 64],
                    1 => ALPHABET[(i / 64) % 64],
                    _ => ALPHABET[k % 64],
                } as char)
                .collect();
            body.push_str(&format!(
                "r relay{i} {identity} CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 10.{}.{}.1 9001 0\ns Exit Fast Running Stable Valid\n",
                i / 256,
                i % 256
            ));
        }
        let germany = |ip: &str| ip.split('.').nth(1) == Some("0");

        let fake = crate::fake_tor::FakeTor::start_with(move |cmd| {
            if cmd == "GETINFO ns/all" {
                return Some(format!("250+ns/all=\n{}\n.\n250 OK", body.trim_end()));
            }
            let args = cmd.strip_prefix("GETINFO ")?;
            if !args.starts_with("ip-to-country/") {
                return None;
            }
            let mut reply = String::new();
            for key in args.split(' ') {
                let ip = key.trim_start_matches("ip-to-country/");
                reply.push_str(&format!(
                    "250-{key}={}\n",
                    if germany(ip) { "de" } else { "nl" }
                ));
            }
            Some(reply + "250 OK")
        })
        .await;

        let snapshot = snapshot(&fake.addr).await.expect("fake Tor answers");

        let batches: Vec<String> = fake
            .commands()
            .into_iter()
            .filter(|c| c.contains("ip-to-country/"))
            .collect();
        assert_eq!(batches.len(), 2, "501 addresses must cost two round trips");
        assert_eq!(batches[0].split(' ').count() - 1, IP_BATCH);
        assert_eq!(snapshot.relays.len(), RELAYS);
        assert_eq!(snapshot.exits, RELAYS);
        assert!(!snapshot.no_geoip);
        let de = (0..RELAYS).filter(|i| i / 256 == 0).count();
        assert_eq!(snapshot.exit_counts.get("de").copied(), Some(de));
        assert_eq!(snapshot.exit_counts.get("nl").copied(), Some(RELAYS - de));
    }
}
