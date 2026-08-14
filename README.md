# rustor

A terminal UI for a running Tor daemon on macOS. Live bandwidth, circuits and
streams; changes exit country without restarting Tor.

rustor attaches to a Tor that is already running — it never starts or stops Tor.
Start Tor first with `tor-on`.

## Requirements

`torrc` must expose the control port:

    SOCKSPort 9050
    ControlPort 9051
    CookieAuthentication 1

The control port binds loopback only, and cookie auth keeps any secret out of
your dotfiles — the cookie is 32 random bytes regenerated in Tor's data
directory on each start. rustor reads the cookie's path from `PROTOCOLINFO`
rather than guessing, so a custom `DataDirectory` works unchanged.

## Run

    cargo run

If the control port isn't up, rustor prints the torrc lines it needs and exits
without touching the terminal.

## Keys

| Key | Action |
|-----|--------|
| `q` / Esc | quit (Tor keeps running) |
| `e` | choose exit country |
| `n` | new circuit (`SIGNAL NEWNYM`) |
| `p` | toggle the Wi-Fi SOCKS proxy |
| `s` | toggle `StrictNodes` |
| `t` | start / stop Tor |
| `?` | help overlay (any key closes) |

In the country picker: type to filter, Up/Down to move, Enter to apply, Esc to
cancel.

## Notes

Changing the exit sends `SETCONF ExitNodes={cc}` followed by `SIGNAL NEWNYM` —
the config change alone leaves existing circuits on their old exit, so the new
circuit is what actually moves your traffic.

By default `StrictNodes` is off: if the chosen country has no usable exit, Tor
silently falls back to another. Press `s` to fail instead of falling back.

The network service is hardcoded to `Wi-Fi`, matching the `tor-on`/`tor-off`
shell functions. Ethernet and tethering are not handled yet.

## Design

See `docs/superpowers/specs/` for the design and `docs/superpowers/plans/` for
the implementation plan.
