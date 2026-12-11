/// Whether oignon can drive the system proxy. Only macOS has a single
/// system-wide SOCKS setting worth writing; on Linux the desktop, the shell
/// and every app disagree, so oignon stays out of it and apps are pointed at
/// `SOCKS_URL` by hand.
pub const SYSTEM: bool = cfg!(target_os = "macos");

/// The address Tor's SOCKS port answers on. `socks5h` so hostnames resolve
/// through Tor, not locally.
pub const SOCKS_URL: &str = "socks5h://127.0.0.1:9050";

#[cfg(not(target_os = "macos"))]
pub fn is_enabled() -> anyhow::Result<bool> {
    Ok(false)
}

#[cfg(not(target_os = "macos"))]
pub fn set_enabled(_on: bool) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
pub use macos::{is_enabled, set_enabled};

#[cfg(target_os = "macos")]
mod macos {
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
            let out =
                "Enabled: Yes\nServer: 127.0.0.1\nPort: 9050\nAuthenticated Proxy Enabled: 0\n";
            assert_eq!(parse_enabled(out), Some(true));
        }

        #[test]
        fn reads_disabled_state() {
            let out =
                "Enabled: No\nServer: 127.0.0.1\nPort: 9050\nAuthenticated Proxy Enabled: 0\n";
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
}

#[cfg(not(target_os = "macos"))]
#[cfg(test)]
mod tests {
    use super::*;

    /// Without a system proxy oignon must never claim one is on: the header
    /// would tell the user their traffic is torified when it is not.
    #[test]
    fn non_macos_has_no_system_proxy() {
        assert!(!is_enabled().unwrap());
        set_enabled(true).unwrap();
        assert!(!is_enabled().unwrap());
    }
}
