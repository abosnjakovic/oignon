use std::path::PathBuf;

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
                Some(Reply { code, lines: std::mem::take(&mut self.lines) })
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

/// One relay in a circuit path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub fp: String,
    pub nick: String,
}

/// The asynchronous events rustor subscribes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorEvent {
    Bw { read: u64, written: u64 },
    Circ { id: u32, status: String, path: Vec<Hop> },
    Stream { id: u32, status: String, circ: u32, target: String },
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
            let path = match it.next() {
                Some(tok) if tok.starts_with('$') => parse_path(tok),
                _ => Vec::new(),
            };
            Some(TorEvent::Circ { id, status, path })
        }
        "STREAM" => Some(TorEvent::Stream {
            id: it.next()?.parse().ok()?,
            status: it.next()?.to_string(),
            circ: it.next()?.parse().ok()?,
            target: it.next()?.to_string(),
        }),
        _ => None,
    }
}

fn parse_path(tok: &str) -> Vec<Hop> {
    tok.split(',')
        .filter_map(|entry| {
            let entry = entry.strip_prefix('$')?;
            let (fp, nick) = entry.split_once(['~', '=']).unwrap_or((entry, ""));
            Some(Hop { fp: fp.to_string(), nick: nick.to_string() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_line_reply() {
        let mut f = Framer::default();
        assert_eq!(
            f.push("250 OK"),
            Some(Reply { code: 250, lines: vec!["OK".into()] })
        );
    }

    #[test]
    fn continuation_lines_accumulate() {
        let mut f = Framer::default();
        assert_eq!(f.push("250-version=0.4.9.11"), None);
        assert_eq!(
            f.push("250 OK"),
            Some(Reply { code: 250, lines: vec!["version=0.4.9.11".into(), "OK".into()] })
        );
    }

    #[test]
    fn multiline_block_unstuffs_dots_and_ends_on_lone_dot() {
        let mut f = Framer::default();
        assert_eq!(f.push("250+ns/id/AAA="), None);
        assert_eq!(f.push("r guard AAA BBB 2026-07-10 00:00:00 1.2.3.4 9001 0"), None);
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
        let ev = f.push("650 BW 1024 2048").expect("event completes immediately");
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
            r#"AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/Users/adam/.tor/control_auth_cookie""#.to_string(),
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
            r#"AUTH METHODS=COOKIE COOKIEFILE="/Users/adam/Application Support/tor/a\"b""#.to_string(),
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
    fn parses_bw_event() {
        assert_eq!(
            parse_event("BW 1024 2048"),
            Some(TorEvent::Bw { read: 1024, written: 2048 })
        );
    }

    #[test]
    fn parses_circ_event_with_full_path() {
        let ev = parse_event("CIRC 5 BUILT $AAA~guard,$BBB~mid,$CCC=exit PURPOSE=GENERAL").unwrap();
        assert_eq!(
            ev,
            TorEvent::Circ {
                id: 5,
                status: "BUILT".into(),
                path: vec![
                    Hop { fp: "AAA".into(), nick: "guard".into() },
                    Hop { fp: "BBB".into(), nick: "mid".into() },
                    Hop { fp: "CCC".into(), nick: "exit".into() },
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
                id: 5,
                status: "BUILT".into(),
                path: vec![
                    Hop { fp: "AAA".into(), nick: String::new() },
                    Hop { fp: "BBB".into(), nick: "mid".into() },
                ],
            }
        );
    }

    #[test]
    fn parses_circ_event_without_path() {
        assert_eq!(
            parse_event("CIRC 7 LAUNCHED PURPOSE=GENERAL"),
            Some(TorEvent::Circ { id: 7, status: "LAUNCHED".into(), path: vec![] })
        );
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

    #[test]
    fn ignores_unknown_events() {
        assert_eq!(parse_event("NOTICE something happened"), None);
    }
}
