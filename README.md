# Shellgate

Shellgate is a passkey-protected, end-to-end encrypted multi-host browser terminal backed by real PTYs. It uses xterm.js for terminal rendering, so interactive programs, full-screen TUIs, terminal escape sequences, and `tmux` work as they do in a normal terminal.

It runs as a **Hub** (with optional local shell access) and lightweight **Agents** on remote hosts that connect outbound over TLS/WebSockets with pinned cryptographic identities and browser-to-host E2EE.

## Build

Install Rust and Node.js, then fetch the third-party frontend assets and build the executable:

```sh
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
cargo test
cargo build --release
```

The resulting `target/release/shellgate` serves all assets from the executable (for both Hub and Agent modes). Node.js and npm are needed only for building. After changing files in `web/src`, `cargo build` is enough.

## Run locally (Hub + local shell)

```sh
./target/release/shellgate
```

Shellgate binds to `127.0.0.1:4173` by default and prints a one-time first-passkey setup code to stderr. Open <http://localhost:4173>, enter that code, and create a passkey. The setup code expires after 15 minutes and is accepted only until the first passkey is registered.

The default Hub state file is `$XDG_STATE_HOME/shellgate/state.json`, or `~/.local/state/shellgate/state.json`. Use `--state PATH` to choose another path, `--host-name NAME` to label the local host, or `--no-local` to run as a relay Hub without exposing a local shell.

## Run behind a TLS reverse proxy

For remote access, terminate HTTPS at a trusted reverse proxy and keep the Hub bound to loopback:

```sh
./target/release/shellgate \
  --listen 127.0.0.1:4173 \
  --origin https://terminal.example.com
```

Configure the proxy to forward HTTP and WebSocket traffic to `127.0.0.1:4173`, and set `--origin` to the exact public origin. Alternatively, Shellgate can serve TLS itself:

```sh
./target/release/shellgate \
  --listen 0.0.0.0:4173 \
  --origin https://terminal.example.com \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem
```

Non-loopback listeners require TLS. The app does not trust forwarded headers. Do not expose a plain-HTTP listener to a network: browser passkeys and Web Crypto E2EE require a secure context (`localhost` is allowed by browsers).

## Connecting Remote Hosts (`shellgate agent`)

Remote hosts connect **outbound** to the Hub over `wss://`, so target hosts behind NAT or firewalls do not need public IPs, open inbound ports, or TLS certificates.

1. In the Hub web UI, open **Hosts** (requires a recent passkey sign-in) and generate a single-use enrollment token.
2. On the target host, run `agent join` (passing the token via stdin or `--token-file` so it does not appear in process arguments):

```sh
printf '%s\n' '<TOKEN>' | ./shellgate agent join \
  --hub https://terminal.example.com \
  --name prod-web-1 \
  --hub-pubkey '<HUB_PUBLIC_KEY>' \
  --require-passkey \
  --token-stdin
```

Use `--hub-fingerprint sha256:<HEX>` when pinning a self-signed TLS certificate directly, or `--hub-ca /path/to/ca.pem` for a private CA.

3. Start the persistent agent daemon:

```sh
./shellgate agent run
```

The default agent state file is `$XDG_STATE_HOME/shellgate/agent.json`, or `~/.local/state/shellgate/agent.json`.

Manage enrolled hosts offline via `shellgate hosts list` and `shellgate hosts revoke <ID_OR_NAME>`, or in the **Hosts** modal (which immediately drops active tunnels on revocation).

## Manage Passkeys

Use **Passkeys** in the toolbar to list, name, add and remove passkeys. Adding or removing one asks for your passkey again if you signed in more than five minutes ago. Removing a passkey signs out every session that used it and closes its terminals. The last passkey cannot be removed.

Agents that verify passkeys themselves (`--require-passkey`) keep their own list, so a removed passkey still works there until you run **Hosts → Sync passkeys** for each of them.

Sign-ins, failed sign-ins, passkey changes and terminal connections are logged to stdout with the client address. Behind a reverse proxy that is the proxy's address; use its access log to find the client.

### Too many pending sign-ins

At most 32 sign-ins can be pending at once, each for up to five minutes, and further ones are refused until some expire. Anyone who can reach the Hub can start a sign-in, so this can be used to block yours. If that happens, start the Hub with `--evict-oldest-challenge` to drop the oldest pending sign-in instead. A flood can then interrupt a sign-in in progress, so also limit requests to `/api/auth/start` per client at the proxy.

## Terminal Clipboard

Shellgate handles OSC 52 clipboard writes, which lets tmux copy-mode yanks reach the browser clipboard. In tmux's default Emacs copy mode, press `Ctrl+B`, `[`, select with `Space` and the movement keys, then press `Enter`. In vi copy mode, use `v` to start the selection and `y` to copy it.

Recent tmux versions default `set-clipboard` to `external`. If it is disabled, enable tmux copy-mode clipboard writes with:

```tmux
set -s set-clipboard external
```

Shellgate sets `TERM=xterm-256color`; `tmux info | grep Ms` should show the OSC 52 capability. If the browser blocks an automatic clipboard write, Shellgate shows a **Copy** retry button. You can also copy a terminal selection with `Ctrl+Shift+C` or `⌘+C` on Mac.

## Security Architecture & Notes

- **Passkeys & Sessions:** Authentication challenges are short-lived and single-use. Session cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` when HTTPS is configured. Sessions expire after 12 hours absolute or 2 hours idle (`--session-idle-secs`), and **Sign out all** invalidates every active session and closes all open terminal tunnels.
- **Browser-to-Host E2EE:** Each terminal tab performs an ephemeral P-256 ECDH handshake signed by the target host's pinned P-256 identity key, deriving directional AES-256-GCM keys with strict sequential frame counters. The Hub relays opaque ciphertext and cannot read PTY output, keystrokes, or uploaded files.
- **Agent-Verified Passkey Gating (`--require-passkey`):** Agents pin the operator's WebAuthn public keys on join and verify a fresh passkey assertion locally inside the E2EE channel before spawning a PTY. Adding/rotating passkeys on the Hub can be synced to online agents via **Sync passkeys** (authorized by an already-pinned passkey).
- **Host/Session Isolation:** Every agent connection authenticates mutually via fresh nonces + P-256 signatures against pinned identities, rejects browser `Origin` headers on agent endpoints, scopes multiplexed session IDs strictly per agent connection, and enforces per-session credit flow control.
- **Browser Openers (`src/opener.rs`):** On Unix, `BROWSER`, `shellgate-open`, `xdg-open`, `gio open`, `sensible-browser`, and `open` forward HTTP(S) URLs over a private socket in `XDG_RUNTIME_DIR` (when safe) or temp dir back to the browser tab as a rate-limited, click-to-open confirmation banner showing the requesting host name (no silent auto-popups).
- **Encrypted File Uploads:** Drop files (up to 50 MiB) onto a connected terminal tab to stream AES-256-GCM encrypted chunks to the target host's private temp directory. Returned paths are validated against control characters and shell-quoted before pasting; uploaded files are deleted automatically when the terminal session closes.

## License

MIT, see [LICENSE](LICENSE). The bundled Hack Nerd Font has its own license, see [web/src/fonts/LICENSE.md](web/src/fonts/LICENSE.md).
