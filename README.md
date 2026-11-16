# Shellgate

Shellgate is a single-host browser terminal backed by a real PTY. It uses xterm.js for terminal rendering, so interactive programs, full-screen TUIs, terminal escape sequences, and tmux work as they do in a normal terminal. Passkeys protect access.

## Build

Install Rust and Node.js, then build the frontend assets and the executable:

```sh
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
cargo test
cargo build --release
```

The resulting `target/release/shellgate` serves all assets from the executable. Node.js and npm are needed only when building or changing the frontend.

## Run locally

```sh
./target/release/shellgate
```

Shellgate binds to `127.0.0.1:4173` by default and prints a one-time first-passkey setup code to stderr. Open <http://localhost:4173>, enter that code, and create a passkey. The setup code expires after 15 minutes and is accepted only until the first passkey is registered.

The default state file is `$XDG_STATE_HOME/shellgate/state.json`, or `~/.local/state/shellgate/state.json`. Use `--state PATH` to choose another path.

## Run behind a TLS reverse proxy

For remote access, terminate HTTPS at a trusted reverse proxy and keep Shellgate bound to loopback:

```sh
./target/release/shellgate \
  --listen 127.0.0.1:4173 \
  --origin https://terminal.example.com
```

Configure the proxy to forward HTTP and WebSocket traffic to `127.0.0.1:4173`, and set the configured origin to the exact public origin. Alternatively, Shellgate can serve TLS itself:

```sh
./target/release/shellgate \
  --listen 0.0.0.0:4173 \
  --origin https://terminal.example.com \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem
```

Non-loopback listeners require TLS. The app does not trust forwarded headers. Do not expose a plain-HTTP listener to a network: browser passkeys require a secure context (localhost is allowed by browsers).

## Notes

- Authentication challenges are short-lived and single-use. Session cookies are HttpOnly, SameSite=Strict, and Secure when HTTPS is configured.
- Passkey data is stored with owner-only file and directory permissions on Unix systems. Sessions are in memory and end when the process restarts.
- Each browser connection receives its own shell PTY. Use `tmux` to keep work running across browser disconnects, then reattach after reconnecting.
- On Unix, browser requests from the shell use the browser tab running Shellgate: `BROWSER`, `shellgate-open`, `xdg-open`, `gio open`, `sensible-browser`, and `open` route HTTP(S) URLs to a new tab. Shellgate adds temporary opener links at the front of the PTY's `PATH` and a private local socket for each terminal; non-URL requests fall through to the system opener. If the browser blocks a new tab, Shellgate shows a link to open it manually.
- Fullscreen is available from the toolbar or with Ctrl/Command+Shift+F. Ctrl/Command+Shift+C copies the current selection and Ctrl/Command+Shift+V pastes.
- The web terminal bundles Hack Nerd Font Mono v3.5.1 for Nerd Font symbol support. Its license and upstream notices are available at `/fonts/LICENSE.md` and `/fonts/README.md`.
- The terminal retries dropped connections automatically with backoff. If the session expires or is invalidated, Shellgate returns to the passkey login screen.

Drop files onto the terminal to upload them to private temporary folders on the Shellgate host and paste their quoted paths (without submitting a command). Multiple files are supported, up to 50 MiB each. Uploaded files remain available until Shellgate exits normally; abrupt termination may leave temporary folders behind.
