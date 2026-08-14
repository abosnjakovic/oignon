use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::process::{Child, Command};

/// A Tor process rustor owns. Spawned children are reaped on stop;
/// adopted daemons are managed by pid alone.
pub enum Daemon {
    Spawned(Child),
    Adopted(u32),
}

/// First pid in `pgrep` output.
pub fn parse_pgrep(output: &str) -> Option<u32> {
    output.lines().next()?.trim().parse().ok()
}

/// Pid of a running `tor`, if any. `pgrep` exits 1 for "no match" —
/// that is `Ok(None)`, not an error.
pub fn find_running() -> Result<Option<u32>> {
    let out = std::process::Command::new("pgrep")
        .args(["-x", "tor"])
        .output()
        .context("running pgrep")?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(parse_pgrep(&String::from_utf8_lossy(&out.stdout)))
}

/// Validate and normalise a 2-letter country code.
pub fn valid_country(s: &str) -> Option<String> {
    (s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        .then(|| s.to_ascii_lowercase())
}

/// Spawn Tor as a child process — never `--runasdaemon`, quitting rustor
/// must take Tor down. `kill_on_drop` is the panic backstop.
pub fn start(country: Option<&str>) -> Result<Daemon> {
    let home = std::env::var("HOME").context("HOME not set")?;
    let mut cmd = Command::new("tor");
    cmd.args(tor_config_args(&home))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(cc) = country {
        cmd.args(["--ExitNodes", &format!("{{{cc}}}")]);
    }
    let child = cmd.spawn().context("spawning tor (is it installed?)")?;
    Ok(Daemon::Spawned(child))
}

/// Use the user's torrc when present; otherwise run on Tor's defaults plus
/// the ports rustor needs — no config file is required. Cookie auth stays on
/// either way, and the GeoIP databases are passed if the user has them
/// (Nix's tor ships none; without them `ip-to-country` answers 551 and every
/// relay shows [??]).
fn tor_config_args(home: &str) -> Vec<String> {
    let torrc = format!("{home}/.config/tor/torrc");
    let mut args = if std::path::Path::new(&torrc).exists() {
        vec!["-f".to_string(), torrc]
    } else {
        ["--SOCKSPort", "9050", "--ControlPort", "9051", "--CookieAuthentication", "1"]
            .map(String::from)
            .to_vec()
    };
    for (flag, file) in [("--GeoIPFile", "geoip"), ("--GeoIPv6File", "geoip6")] {
        let path = format!("{home}/.config/tor/{file}");
        if std::path::Path::new(&path).exists() {
            args.push(flag.to_string());
            args.push(path);
        }
    }
    args
}

impl Daemon {
    /// SIGTERM, wait up to 5 s for a clean exit, then SIGKILL.
    /// SIGTERM is best-effort: a Tor that already died is success.
    pub async fn stop(self) -> Result<()> {
        match self {
            Daemon::Spawned(mut child) => {
                let Some(pid) = child.id() else { return Ok(()) };
                let _ = sigterm(pid).await;
                if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                    child.kill().await.context("SIGKILL after timeout")?;
                }
                Ok(())
            }
            Daemon::Adopted(pid) => {
                let _ = sigterm(pid).await;
                for _ in 0..10 {
                    if !alive(pid).await {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let status = Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .status()
                    .await
                    .context("running kill -9")?;
                if !status.success() {
                    bail!("kill -9 {pid} failed");
                }
                Ok(())
            }
        }
    }
}

async fn sigterm(pid: u32) -> Result<()> {
    let status = Command::new("kill").arg(pid.to_string()).status().await.context("running kill")?;
    if !status.success() {
        bail!("kill {pid} failed");
    }
    Ok(())
}

/// `kill -0` probes liveness without sending a signal.
async fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The verified external IP as seen through Tor, or None on any failure.
pub async fn fetch_external_ip() -> Option<String> {
    let out = Command::new("curl")
        .args([
            "-s",
            "--max-time",
            "30",
            "--socks5-hostname",
            "127.0.0.1:9050",
            "https://check.torproject.org/api/ip",
        ])
        .output()
        .await
        .ok()?;
    parse_check_ip(&String::from_utf8_lossy(&out.stdout))
}

/// Extract the IP from `{"IsTor":true,"IP":"1.2.3.4"}`.
pub fn parse_check_ip(body: &str) -> Option<String> {
    if !body.contains("\"IsTor\":true") {
        return None;
    }
    let (_, rest) = body.split_once("\"IP\":\"")?;
    let (ip, _) = rest.split_once('"')?;
    Some(ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgrep_first_pid_wins() {
        assert_eq!(parse_pgrep("123\n456\n"), Some(123));
    }

    #[test]
    fn pgrep_empty_or_garbage_is_none() {
        assert_eq!(parse_pgrep(""), None);
        assert_eq!(parse_pgrep("abc\n"), None);
    }

    #[test]
    fn country_codes_normalise_to_lowercase() {
        assert_eq!(valid_country("DE"), Some("de".to_string()));
        assert_eq!(valid_country("se"), Some("se".to_string()));
    }

    #[test]
    fn bad_country_codes_are_rejected() {
        assert_eq!(valid_country("deu"), None);
        assert_eq!(valid_country("d1"), None);
        assert_eq!(valid_country(""), None);
    }

    fn scratch_home(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rustor-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(dir.join(".config/tor")).unwrap();
        dir.to_str().unwrap().to_string()
    }

    /// No torrc → Tor's defaults plus the ports rustor needs. rustor must
    /// not require a config file to exist.
    #[test]
    fn missing_torrc_falls_back_to_default_flags() {
        let home = scratch_home("no-torrc");
        let args = tor_config_args(&home);
        assert_eq!(
            args,
            ["--SOCKSPort", "9050", "--ControlPort", "9051", "--CookieAuthentication", "1"]
        );
    }

    #[test]
    fn existing_torrc_is_used_verbatim() {
        let home = scratch_home("with-torrc");
        let torrc = format!("{home}/.config/tor/torrc");
        std::fs::write(&torrc, "ControlPort 9051\n").unwrap();
        assert_eq!(tor_config_args(&home), ["-f", &torrc]);
    }

    #[test]
    fn geoip_files_are_passed_when_present() {
        let home = scratch_home("geoip");
        let geoip = format!("{home}/.config/tor/geoip");
        std::fs::write(&geoip, "").unwrap();
        let args = tor_config_args(&home);
        assert!(args.windows(2).any(|w| w == ["--GeoIPFile".to_string(), geoip.clone()]));
        assert!(!args.contains(&"--GeoIPv6File".to_string()), "geoip6 absent, flag must be too");
    }

    #[test]
    fn check_ip_extracts_the_tor_exit_ip() {
        assert_eq!(
            parse_check_ip(r#"{"IsTor":true,"IP":"192.42.116.68"}"#),
            Some("192.42.116.68".to_string())
        );
    }

    /// `IsTor:false` means the request did NOT go through Tor — showing
    /// that IP would falsely imply traffic is torified.
    #[test]
    fn check_ip_rejects_non_tor_responses() {
        assert_eq!(parse_check_ip(r#"{"IsTor":false,"IP":"203.0.113.9"}"#), None);
    }

    #[test]
    fn check_ip_rejects_garbage() {
        assert_eq!(parse_check_ip(""), None);
        assert_eq!(parse_check_ip("<html>captive portal</html>"), None);
    }
}
