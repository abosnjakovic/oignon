# rustor

A terminal UI that owns Tor on macOS. Starts Tor when it is not running,
adopts one that is, shows live bandwidth, circuits and streams, changes exit
country without restarting, verifies the real exit IP through Tor itself —
and stops Tor (and the Wi-Fi proxy) when you quit.

The `tor-on`/`tor-off` shell functions are no longer needed; rustor replaces
them.

![live dashboard: bandwidth, circuits, streams, verified exit IP](docs/vhs/dashboard.gif)

## Requirements

`~/.config/tor/torrc` must expose the control port:

    SOCKSPort 9050
    ControlPort 9051
    CookieAuthentication 1

The control port binds loopback only, and cookie auth keeps any secret out of
your dotfiles — the cookie is 32 random bytes regenerated in Tor's data
directory on each start. rustor reads the cookie's path from `PROTOCOLINFO`
rather than guessing, so a custom `DataDirectory` works unchanged.

## Run

    cargo run           # starts Tor if needed, adopts it if running
    cargo run de        # same, requesting exits in Germany

Quitting rustor stops Tor and disables the Wi-Fi SOCKS proxy. A Tor found
already running at launch is adopted and owned — quit stops it too.

## Keys

| Key | Action |
|-----|--------|
| `q` / Esc | quit (stops Tor, proxy off) |
| `e` | choose exit country |
| `n` | new circuit (`SIGNAL NEWNYM`) |
| `p` | toggle the Wi-Fi SOCKS proxy |
| `s` | toggle `StrictNodes` |
| `t` | start / stop Tor |
| `?` | help overlay (any key closes) |

In the country picker: type to filter, Up/Down to move, Enter to apply, Esc to
cancel.

![choosing a German exit, then re-verifying the IP](docs/vhs/picker.gif)

![the ? help overlay](docs/vhs/help.gif)

## Notes

The header's `exit:` is the relay your traffic actually leaves through,
derived from live circuit and stream events; `want:` is what you asked for.
`ip:` is the exit IP verified through Tor via check.torproject.org, refreshed
after connect and after every exit change.

Changing the exit sends `SETCONF ExitNodes={cc}` followed by `SIGNAL NEWNYM` —
the config change alone leaves existing circuits on their old exit, so the new
circuit is what actually moves your traffic.

By default `StrictNodes` is off: if the chosen country has no usable exit, Tor
silently falls back to another. Press `s` to fail instead of falling back.

The network service is hardcoded to `Wi-Fi`. Ethernet and tethering are not
handled yet.

## Design

See `docs/superpowers/specs/` for the designs and `docs/superpowers/plans/`
for the implementation plans.
