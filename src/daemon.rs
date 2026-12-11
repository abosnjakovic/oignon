use anyhow::{Context, Result, bail};
use std::time::Duration;
use tokio::process::{Child, Command};

/// A Tor process oignon owns. Spawned children are reaped on stop;
/// adopted daemons are managed by pid alone.
pub enum Daemon {
    Spawned(Child),
    Adopted(u32),
}

/// First pid in `pgrep` output.
pub fn parse_pgrep(output: &str) -> Option<u32> {
    output.lines().next()?.trim().parse().ok()
}

/// Pid of a running `tor` owned by this user, if any. `pgrep` exits 1 for
/// "no match" — that is `Ok(None)`, not an error. The user filter keeps
/// oignon from adopting a system tor service whose cookie it cannot read
/// and whose process it cannot stop.
pub fn find_running() -> Result<Option<u32>> {
    let user = std::env::var("USER").context("USER not set")?;
    let out = std::process::Command::new("pgrep")
        .args(["-x", "-u", &user, "tor"])
        .output()
        .context("running pgrep")?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(parse_pgrep(&String::from_utf8_lossy(&out.stdout)))
}

/// Validate and normalise a 2-letter country code.
pub fn valid_country(s: &str) -> Option<String> {
    (s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic())).then(|| s.to_ascii_lowercase())
}

/// Bridge transports oignon offers, each with its `pluggableTransports` key
/// in the bundle's `pt_config.json`. Snowflake's client is `lyrebird` too,
/// but it is configured through its own entry.
const TRANSPORTS: [(&str, &str); 2] = [("obfs4", "lyrebird"), ("snowflake", "snowflake")];

/// The transport name, if oignon knows it.
pub fn valid_transport(name: &str) -> Option<&'static str> {
    TRANSPORTS
        .iter()
        .find(|(transport, _)| *transport == name)
        .map(|(transport, _)| *transport)
}

/// Where the bundle keeps `lyrebird` and `pt_config.json`. Only the bundle
/// ships them — a tor from PATH has no pluggable transports of its own.
pub fn pt_dir(home: &str) -> String {
    format!("{home}/.local/share/oignon/tor/pluggable_transports")
}

/// Tor command-line arguments for the bundle's built-in bridges of one
/// transport, read from `pt_config.json`.
///
/// Repeated `--Bridge` arguments accumulate, and command-line values replace
/// the torrc's for the same option, so one pair per line is right either way.
pub fn bridge_args(config: &str, pt_dir: &str, transport: &str) -> Result<Vec<String>> {
    let plugin_key = TRANSPORTS
        .iter()
        .find(|(name, _)| *name == transport)
        .map(|(_, key)| *key)
        .with_context(|| format!("unknown transport `{transport}`"))?;
    let config: serde_json::Value =
        serde_json::from_str(config).context("parsing pt_config.json")?;

    let plugin = config["pluggableTransports"][plugin_key]
        .as_str()
        .with_context(|| format!("no {plugin_key} entry in pt_config.json"))?
        // The option name is passed separately on the command line.
        .strip_prefix("ClientTransportPlugin ")
        .with_context(|| format!("{plugin_key} entry is not a ClientTransportPlugin line"))?
        // `${pt_path}` is concatenated straight onto the binary name.
        .replace("${pt_path}", &format!("{pt_dir}/"));

    let lines = config["bridges"][transport]
        .as_array()
        .with_context(|| format!("no {transport} bridges in pt_config.json"))?;
    let mut args = vec![
        "--UseBridges".to_string(),
        "1".to_string(),
        "--ClientTransportPlugin".to_string(),
        plugin,
    ];
    for line in lines {
        let line = line.as_str().context("bridge line is not a string")?;
        args.push("--Bridge".to_string());
        args.push(line.to_string());
    }
    Ok(args)
}

/// Tor Expert Bundle pinned for self-install when no `tor` exists.
pub const BUNDLE_VERSION: &str = "15.0.19";
/// Keyed by OS then arch: 15.0.19 ships no linux-aarch64 build, so that pair
/// is deliberately absent.
const BUNDLE_SHA256: &[(&str, &str, &str)] = &[
    (
        "macos",
        "aarch64",
        "c99cf6f69740a443c7fffaf598ceb0952b3914041507c8afe11bed84a3333eb1",
    ),
    (
        "macos",
        "x86_64",
        "95243f76bcf05d6179d017c3f3e4ece7b53cc58dff1ba617b03a2fe2c8298b5b",
    ),
    (
        "linux",
        "x86_64",
        "5a8f19f5f119b5fa2a8fd799a3a532e3236ad36164241800d6302e32f0e1c2a9",
    ),
];

fn bundle_sha256(os: &str, arch: &str) -> Result<&'static str> {
    BUNDLE_SHA256
        .iter()
        .find(|(o, a, _)| *o == os && *a == arch)
        .map(|(_, _, sha)| *sha)
        .with_context(|| format!("no pinned bundle for {os} {arch}"))
}

/// dist.torproject.org serves only current releases — it 404s on 15.0.19 —
/// so the pinned version comes from the archive.
fn bundle_url(os: &str, arch: &str) -> String {
    format!(
        "https://archive.torproject.org/tor-package-archive/torbrowser/{BUNDLE_VERSION}/tor-expert-bundle-{os}-{arch}-{BUNDLE_VERSION}.tar.gz"
    )
}

/// Locate a usable tor binary: PATH first, then a previous bundle download.
pub fn find_tor(home: &str) -> Option<String> {
    let on_path = std::process::Command::new("which")
        .arg("tor")
        .output()
        .is_ok_and(|o| o.status.success());
    if on_path {
        return Some("tor".to_string());
    }
    let bundled = format!("{home}/.local/share/oignon/tor/tor");
    std::path::Path::new(&bundled).exists().then_some(bundled)
}

/// Download, verify, extract, and sign the Tor Expert Bundle.
/// Returns the path of the installed tor binary.
pub async fn install_tor(home: &str) -> Result<String> {
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let sha = bundle_sha256(os, arch)?;

    let dest = format!("{home}/.local/share/oignon");
    std::fs::create_dir_all(&dest).context("creating ~/.local/share/oignon")?;
    let tarball = format!("{dest}/tor-expert-bundle.tar.gz");

    eprintln!("downloading Tor Expert Bundle {BUNDLE_VERSION} ({os} {arch})…");
    let status = Command::new("curl")
        .args([
            "-sf",
            "--max-time",
            "300",
            "-o",
            &tarball,
            &bundle_url(os, arch),
        ])
        .status()
        .await
        .context("running curl")?;
    if !status.success() {
        bail!("download failed");
    }

    // Refuse anything that does not match the pinned checksum.
    let (sha_tool, sha_args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("shasum", &["-a", "256"])
    } else {
        ("sha256sum", &[])
    };
    let out = Command::new(sha_tool)
        .args(sha_args)
        .arg(&tarball)
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let got = stdout.split_whitespace().next().unwrap_or("");
    if got != sha {
        let _ = std::fs::remove_file(&tarball);
        bail!("checksum mismatch for {}: got {got}", bundle_url(os, arch));
    }

    let status = Command::new("tar")
        .args(["-xzf", &tarball, "-C", &dest, "tor", "data"])
        .status()
        .await
        .context("running tar")?;
    let _ = std::fs::remove_file(&tarball);
    if !status.success() {
        bail!("extracting bundle failed");
    }

    let tor_bin = format!("{dest}/tor/tor");
    #[cfg(target_os = "macos")]
    codesign(&dest, &tor_bin).await?;
    eprintln!("installed to {tor_bin}");
    Ok(tor_bin)
}

/// Ad-hoc sign: Apple Silicon SIGKILLs unsigned arm64 binaries, and the
/// bundle ships unsigned. `-f` re-signs on reinstall.
#[cfg(target_os = "macos")]
async fn codesign(dest: &str, tor_bin: &str) -> Result<()> {
    let mut to_sign = vec![tor_bin.to_string()];
    for entry in std::fs::read_dir(format!("{dest}/tor"))?.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "dylib") {
            to_sign.push(path.to_string_lossy().into_owned());
        }
    }
    let status = Command::new("codesign")
        .args(["-s", "-", "-f"])
        .args(&to_sign)
        .status()
        .await?;
    if !status.success() {
        bail!("codesign failed");
    }
    Ok(())
}

/// Spawn Tor as a child process — never `--runasdaemon`, quitting oignon
/// must take Tor down. `kill_on_drop` is the panic backstop.
pub fn start(tor_bin: &str, country: Option<&str>, bridges: Option<&str>) -> Result<Daemon> {
    let home = std::env::var("HOME").context("HOME not set")?;
    let mut cmd = Command::new(tor_bin);
    cmd.args(tor_config_args(&home))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    // The bundled Linux tor loads libevent from beside itself, not from the
    // system; a bare "tor" from PATH has no parent and needs nothing.
    if let Some(dir) = std::path::Path::new(tor_bin)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        cmd.env("LD_LIBRARY_PATH", dir);
    }
    if let Some(cc) = country {
        cmd.args(["--ExitNodes", &format!("{{{cc}}}")]);
    }
    if let Some(transport) = bridges {
        let pt_dir = pt_dir(&home);
        let config = std::fs::read_to_string(format!("{pt_dir}/pt_config.json"))
            .context("reading pt_config.json — reinstall the Tor Expert Bundle")?;
        cmd.args(bridge_args(&config, &pt_dir, transport)?);
    }
    let child = cmd.spawn().context("spawning tor (is it installed?)")?;
    Ok(Daemon::Spawned(child))
}

/// Use the user's torrc when present; otherwise run on Tor's defaults plus
/// the ports oignon needs — no config file is required. Cookie auth stays on
/// either way, and the GeoIP databases are passed if the user has them
/// (Nix's tor ships none; without them `ip-to-country` answers 551 and every
/// relay shows [??]).
fn tor_config_args(home: &str) -> Vec<String> {
    let torrc = format!("{home}/.config/tor/torrc");
    let mut args = if std::path::Path::new(&torrc).exists() {
        vec!["-f".to_string(), torrc]
    } else {
        [
            "--SOCKSPort",
            "9050",
            "--ControlPort",
            "9051",
            "--CookieAuthentication",
            "1",
        ]
        .map(String::from)
        .to_vec()
    };
    for (flag, file) in [("--GeoIPFile", "geoip"), ("--GeoIPv6File", "geoip6")] {
        let user = format!("{home}/.config/tor/{file}");
        let bundled = format!("{home}/.local/share/oignon/data/{file}");
        let path = if std::path::Path::new(&user).exists() {
            user
        } else if std::path::Path::new(&bundled).exists() {
            bundled
        } else {
            continue;
        };
        args.push(flag.to_string());
        args.push(path);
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
                if tokio::time::timeout(Duration::from_secs(5), child.wait())
                    .await
                    .is_err()
                {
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
    let status = Command::new("kill")
        .arg(pid.to_string())
        .status()
        .await
        .context("running kill")?;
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

    /// Trimmed from the 15.0.19 bundle's `pluggable_transports/pt_config.json`:
    /// two of the seven obfs4 lines, one of the two snowflake lines.
    const PT_CONFIG: &str = r#"{
      "recommendedDefault": "obfs4",
      "pluggableTransports": {
        "lyrebird": "ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ${pt_path}lyrebird",
        "snowflake": "ClientTransportPlugin snowflake exec ${pt_path}lyrebird",
        "conjure": "ClientTransportPlugin conjure exec ${pt_path}conjure-client -registerURL https://registration.refraction.network/api"
      },
      "bridges": {
        "meek": ["meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN"],
        "obfs4": [
          "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
          "obfs4 185.177.207.154:8443 2A6EA6A74E4C98CC1DC3E7F57BEA060C6A64B382 cert=XF4F3qLBiXBqpuTVJ1uMmUDXqRe/HCYNaVwpa5lWXVVFwuc0mSsQDYOfRjWyLG6qJUk+2Q iat-mode=0"
        ],
        "snowflake": ["snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=foursquare.com,github.githubassets.com ice=stun:stun.l.google.com:19302 utls-imitate=hellorandomizedalpn"]
      }
    }"#;

    /// Tor runs the transport binary itself, so the plugin line must carry an
    /// absolute path, and every bridge of that transport must reach the
    /// command line — Tor tries them in turn and most are blocked somewhere.
    #[test]
    fn obfs4_bridges_come_from_the_bundle_config() {
        let args = bridge_args(
            PT_CONFIG,
            "/home/u/.local/share/oignon/tor/pluggable_transports",
            "obfs4",
        )
        .expect("the recorded config holds obfs4");

        assert_eq!(args[..2], ["--UseBridges", "1"]);
        assert_eq!(args[2], "--ClientTransportPlugin");
        assert_eq!(
            args[3],
            "meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec /home/u/.local/share/oignon/tor/pluggable_transports/lyrebird"
        );
        let bridges: Vec<&String> = args[4..]
            .chunks(2)
            .map(|pair| {
                assert_eq!(pair[0], "--Bridge");
                &pair[1]
            })
            .collect();
        assert_eq!(bridges.len(), 2, "{args:?}");
        assert!(
            bridges.iter().all(|line| line.starts_with("obfs4 ")),
            "{bridges:?}"
        );
    }

    /// Snowflake runs on lyrebird too, but under its own plugin entry — the
    /// obfs4 entry does not list `snowflake`, so Tor would reject the bridges.
    #[test]
    fn snowflake_uses_its_own_plugin_entry() {
        let args = bridge_args(PT_CONFIG, "/pt", "snowflake")
            .expect("the recorded config holds snowflake");

        assert_eq!(args[3], "snowflake exec /pt/lyrebird");
        assert_eq!(
            args.iter().filter(|a| *a == "--Bridge").count(),
            1,
            "{args:?}"
        );
    }

    #[test]
    fn unknown_transports_are_refused() {
        assert!(bridge_args(PT_CONFIG, "/pt", "meek").is_err());
        assert_eq!(valid_transport("obfs4"), Some("obfs4"));
        assert_eq!(valid_transport("meek"), None);
    }

    fn scratch_home(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("oignon-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(dir.join(".config/tor")).unwrap();
        dir.to_str().unwrap().to_string()
    }

    /// No torrc → Tor's defaults plus the ports oignon needs. oignon must
    /// not require a config file to exist.
    #[test]
    fn missing_torrc_falls_back_to_default_flags() {
        let home = scratch_home("no-torrc");
        let args = tor_config_args(&home);
        assert_eq!(
            args,
            [
                "--SOCKSPort",
                "9050",
                "--ControlPort",
                "9051",
                "--CookieAuthentication",
                "1"
            ]
        );
    }

    #[test]
    fn existing_torrc_is_used_verbatim() {
        let home = scratch_home("with-torrc");
        let torrc = format!("{home}/.config/tor/torrc");
        std::fs::write(&torrc, "ControlPort 9051\n").unwrap();
        assert_eq!(tor_config_args(&home), ["-f", &torrc]);
    }

    /// The pinned version only exists on the archive host, and the filename
    /// carries both OS and arch — a wrong one downloads someone else's build.
    #[test]
    fn bundle_url_embeds_os_arch_and_version() {
        assert_eq!(
            bundle_url("macos", "aarch64"),
            format!(
                "https://archive.torproject.org/tor-package-archive/torbrowser/{BUNDLE_VERSION}/tor-expert-bundle-macos-aarch64-{BUNDLE_VERSION}.tar.gz"
            )
        );
        assert_eq!(
            bundle_url("linux", "x86_64"),
            format!(
                "https://archive.torproject.org/tor-package-archive/torbrowser/{BUNDLE_VERSION}/tor-expert-bundle-linux-x86_64-{BUNDLE_VERSION}.tar.gz"
            )
        );
    }

    /// An unpinned platform must fail loudly: installing an unverified Tor
    /// is worse than not installing one.
    #[test]
    fn hashes_are_pinned_per_os_and_arch() {
        assert_eq!(
            bundle_sha256("linux", "x86_64").unwrap(),
            "5a8f19f5f119b5fa2a8fd799a3a532e3236ad36164241800d6302e32f0e1c2a9"
        );
        assert_ne!(
            bundle_sha256("linux", "x86_64").unwrap(),
            bundle_sha256("macos", "x86_64").unwrap()
        );
        assert!(bundle_sha256("linux", "aarch64").is_err());
    }

    /// A user-managed geoip beats the bundle's copy.
    #[test]
    fn user_geoip_wins_over_bundled() {
        let home = scratch_home("geoip-precedence");
        let user = format!("{home}/.config/tor/geoip");
        std::fs::create_dir_all(format!("{home}/.local/share/oignon/data")).unwrap();
        std::fs::write(&user, "").unwrap();
        std::fs::write(format!("{home}/.local/share/oignon/data/geoip"), "").unwrap();
        let args = tor_config_args(&home);
        assert!(
            args.windows(2)
                .any(|w| w == ["--GeoIPFile".to_string(), user.clone()])
        );
    }

    /// Bundle data is the fallback when the user has no geoip files.
    #[test]
    fn bundled_geoip_used_when_user_has_none() {
        let home = scratch_home("geoip-bundled");
        let bundled = format!("{home}/.local/share/oignon/data/geoip");
        std::fs::create_dir_all(format!("{home}/.local/share/oignon/data")).unwrap();
        std::fs::write(&bundled, "").unwrap();
        let args = tor_config_args(&home);
        assert!(
            args.windows(2)
                .any(|w| w == ["--GeoIPFile".to_string(), bundled.clone()])
        );
    }

    #[test]
    fn geoip_files_are_passed_when_present() {
        let home = scratch_home("geoip");
        let geoip = format!("{home}/.config/tor/geoip");
        std::fs::write(&geoip, "").unwrap();
        let args = tor_config_args(&home);
        assert!(
            args.windows(2)
                .any(|w| w == ["--GeoIPFile".to_string(), geoip.clone()])
        );
        assert!(
            !args.contains(&"--GeoIPv6File".to_string()),
            "geoip6 absent, flag must be too"
        );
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
        assert_eq!(
            parse_check_ip(r#"{"IsTor":false,"IP":"203.0.113.9"}"#),
            None
        );
    }

    #[test]
    fn check_ip_rejects_garbage() {
        assert_eq!(parse_check_ip(""), None);
        assert_eq!(parse_check_ip("<html>captive portal</html>"), None);
    }
}
