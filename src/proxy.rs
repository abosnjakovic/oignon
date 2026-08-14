use anyhow::{Context, Result, bail};
use std::process::Command;

// ponytail: the network service is hardcoded to Wi-Fi, matching tor-on.fish.
// Breaks on Ethernet or tethering. Upgrade path: enumerate services with
// `networksetup -listallnetworkservices` and let the user pick.
const SERVICE: &str = "Wi-Fi";
const HOST: &str = "127.0.0.1";
const PORT: &str = "9050";

/// Extract the `Enabled:` line. Anchored at line start so that
/// `Authenticated Proxy Enabled: 0` cannot match.
fn parse_enabled(output: &str) -> Option<bool> {
    output
        .lines()
        .find_map(|l| l.strip_prefix("Enabled: "))
        .map(|v| v.trim() == "Yes")
}

fn run(args: &[&str]) -> Result<String> {
    let out = Command::new("networksetup")
        .args(args)
        .output()
        .context("running networksetup")?;
    if !out.status.success() {
        bail!(
            "networksetup {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Read the current SOCKS proxy state from the system.
pub fn is_enabled() -> Result<bool> {
    let out = run(&["-getsocksfirewallproxy", SERVICE])?;
    parse_enabled(&out).context("no `Enabled:` line in networksetup output")
}

/// Point the SOCKS proxy at Tor and turn it on, or turn it off.
pub fn set_enabled(on: bool) -> Result<()> {
    if on {
        run(&["-setsocksfirewallproxy", SERVICE, HOST, PORT])?;
    }
    run(&[
        "-setsocksfirewallproxystate",
        SERVICE,
        if on { "on" } else { "off" },
    ])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_enabled_state() {
        let out = "Enabled: Yes\nServer: 127.0.0.1\nPort: 9050\nAuthenticated Proxy Enabled: 0\n";
        assert_eq!(parse_enabled(out), Some(true));
    }

    #[test]
    fn reads_disabled_state() {
        let out = "Enabled: No\nServer: 127.0.0.1\nPort: 9050\nAuthenticated Proxy Enabled: 0\n";
        assert_eq!(parse_enabled(out), Some(false));
    }

    /// `Authenticated Proxy Enabled: 0` must not be mistaken for the state line.
    #[test]
    fn ignores_authenticated_proxy_line() {
        let out = "Authenticated Proxy Enabled: 0\nEnabled: Yes\n";
        assert_eq!(parse_enabled(out), Some(true));
    }

    #[test]
    fn absent_state_is_none() {
        assert_eq!(parse_enabled("Server: 127.0.0.1\n"), None);
    }
}
