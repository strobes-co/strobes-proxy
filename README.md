# Strobes Proxy

An intercepting HTTP/HTTPS proxy and manual web-testing suite, written in Rust,
with its own certificate authority and a browser-based UI.

## Download

Each [release](../../releases) has:

| | Desktop app (double-click) | Command line |
|---|---|---|
| macOS | `Strobes-Proxy-…-macos-universal.dmg`: drag **Strobes Proxy** to Applications | `strobes-proxy-macos-arm64.tar.gz`, `…-macos-x86_64.tar.gz` |
| Windows | `…-windows-x86_64-setup.exe` (installer, no admin needed) or `…-portable.zip` | `strobes-proxy-windows-x86_64.zip` |
| Linux | `Strobes-Proxy-…-linux-x86_64.AppImage` / `…-linux-aarch64.AppImage` | `strobes-proxy-linux-x86_64.tar.gz` (static), `…-linux-arm64.tar.gz` |

The desktop app starts the proxy and opens the UI in your browser. On macOS it
lives in the menu bar and on Windows in the system tray (Open, Open browser,
Quit); on Linux, quit from the UI (command palette › Quit Strobes Proxy).
Opening it again while it runs just opens the UI. If the default ports are
taken it picks free ones (shown in the UI and the menu).

The apps aren't signed with a paid developer certificate yet, so the first
launch needs one extra step: on macOS right-click the app › **Open** (or
System Settings › Privacy & Security › Open Anyway); on Windows choose **More
info › Run anyway**; on Linux make the AppImage executable
(`chmod +x Strobes-Proxy-*.AppImage`).

To build from source you need Rust (stable): `cargo build --release` (command
line) or `cargo build --release --features app` (desktop app);
`packaging/` has the scripts that make the .dmg, installer and AppImage. To
publish a release, push a tag such as `v0.2.0`.

## Run

```sh
cargo run --release
# or, to keep your work in a project file:
cargo run --release -- --project ~/projects/acme.json
```

```
proxy : http://127.0.0.1:8080      point your browser / tool here
UI    : http://127.0.0.1:8081      open this in a browser
CA    : ~/.strobes-proxy/ca.pem    trust this to intercept HTTPS
```

Options: `--proxy <addr>`, `--ui <addr>`, `--data-dir <dir>`,
`--project <file>` (opened if it exists, created otherwise, then auto-saved),
`--config-file <file>` (proxy settings JSON, as exported from Settings),
`--api-key <key>` (lets other hosts use the REST API with `X-API-Key`),
`--insecure` (skip upstream certificate checks, for self-signed targets).

### Headless scans (CI)

```sh
strobes-proxy scan https://staging.example.com/ --report report.html --json issues.json \
    --header "Cookie: session=…" --fail-on high
```

Crawls and audits without the UI, writes the HTML report (and JSON), prints the
findings, and exits with status 2 when an issue at or above `--fail-on` is
found. Other options: `--max-pages`, `--max-depth`, `--no-time-based`.

### REST API

With `--api-key`, clients on other hosts can call `POST /api/v1/scan` (same
fields as the New scan dialog: `kind`, `urls`, `max_pages`, …), poll
`GET /api/v1/scan/{id}` for status and issues, and list `GET /api/v1/issues`,
sending `X-API-Key: <key>`. Bind the UI to a reachable address with `--ui`.

The quickest start is **Open browser** (top right of the UI): it launches
Chrome, Chromium, Edge or Brave with its own profile, pointed at the proxy and
trusting the proxy's certificates, so nothing needs installing.

## Trusting the CA in other clients

The CA is generated on first run and reused afterwards. Export it from
Settings → Proxy listener, from `http://strobes.proxy/` while proxied, or use
the file on disk.

```sh
curl -x http://127.0.0.1:8080 --cacert ~/.strobes-proxy/ca.pem https://example.com/
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/.strobes-proxy/ca.pem   # macOS
```

`~/.strobes-proxy/ca.key` (and `leaf.key`) can sign certificates for any site.
Keep them private, and remove the CA from trust stores when you are done.

## Tools

| Tab | What it does |
| --- | --- |
| **Dashboard** | **New scan** (crawl and audit), running scans and Fuzzer attacks with progress, pause/stop and scan details (audit items, event log), issue activity feed, traffic summary, event log (TLS failures, pass-through, attacks, project saves). |
| **Target** | **Site map**: host/folder/file tree built from traffic plus links found in HTML (grey = discovered, not requested; bold = in scope), with a contents table, message view and issue severity markers. **Issues**: findings from the passive scanner with severity, confidence, advisory (background, remediation, references, CWE), the evidence highlighted in the request and response, false-positive marking, notes, and an HTML report. **Scope**: include/exclude rules, basic (URL prefix) or advanced (protocol, host, port and file regexes). |
| **Proxy** | **Intercept**: hold requests and responses in a queue, edit and forward, drop, "forward and intercept the response", "don't intercept this host". **HTTP history**: sortable, column-configurable table with filter dialog (scope, MIME type, status, search including bodies, extensions, annotations, or a JavaScript filter), highlights, notes, original/edited versions, HAR import/export. **WebSockets history**: every message in both directions; send a connection to Replay. **DOM testing**: inject hooks into pages so a per-install canary reaching a DOM XSS sink, postMessage traffic and client-side prototype pollution are reported (see below). **Match and replace**: rules on request/response headers, bodies and the request line, with a test pane. |
| **Fuzzer** | `§` payload positions (Add/Clear/Auto), four attack types (sniper, battering ram, pitchfork, cluster bomb), payload types (simple list with built-in wordlists, numbers, brute forcer, null payloads, OOB, extension-generated, character substitution, case modification, character frobber, bit flipper, username generator, dates), processing rules (prefix, suffix, regex replace, case, encode, decode, hash, skip), URL-encoding, concurrency and delay, grep match / extract / payload reflection. Results table with pause, resume, stop and CSV export. |
| **Replay** | HTTP and **WebSocket** tabs (connect with a recorded handshake's headers, send and see messages); numbered, renameable tabs; send, cancel, step through earlier sends, follow redirects; close/duplicate/reopen tabs. **Tab groups** can be sent in sequence or in parallel with last-byte synchronisation (every request is written except its final byte, then all final bytes are released together) for race-condition testing. |
| **OOB Server** | Self-hosted out-of-band interaction server (HTTP and DNS listeners). Copy payloads, see every interaction with its source and raw request. The scanner and the Fuzzer (OOB payload type) use it, and "Insert OOB payload" works in any editor. |
| **Token Analyzer** | Live capture of a cookie or regex-extracted token (concurrent requests), or paste/load tokens. Character-level (distribution and transition) and bit-level (monobit and runs) tests per position, FIPS 140-2 tests, and an effective-entropy estimate with charts. |
| **Decoder** | Stacked transforms: URL, HTML, Base64, hex, octal, binary, gzip; MD5/SHA hashes; smart decode. |
| **Comparer** | Word or byte diff of any two items, with modified/deleted/added colouring and synced scrolling. |
| **Extensions** | Installed extensions (output, errors, code), a store of bundled extensions (JWT editor view, copy as Python requests, highlight server errors, secrets finder, wordlist generator), the **script library** (filters, custom history columns and Replay custom actions) and API documentation. Extensions are JavaScript run in the UI with an `api` object: context menu items, editor views, columns, tabs, palette actions with hotkeys, Replay custom actions, Fuzzer payload generators, event hooks, custom issues and storage. |
| **Logger** | Every request from every tool (Proxy, Replay, Fuzzer), with the same filter as history. |
| **Organizer** | Items you want to keep, with a status (New, In progress, Postponed, Done, Ignored) and Markdown notes, grouped into **collections** with an About note each. A collection can be shared as an encrypted file (AES-256-GCM, key derived from a passphrase with PBKDF2) and imported by another tester. |

Shared across tools:

- **Message editor**: Pretty / Raw / Hex / Render views, syntax colouring,
  search bar (text or regex), line-wrap toggle, original/edited toggle, and a
  context menu to send to other tools, copy as curl, change the request method,
  and URL/HTML/Base64 encode or decode the selection.
- **Inspector**: request attributes, query, body (form or JSON) and cookie
  parameters, headers (editable in Intercept and Replay: double-click to edit, + to add, × to remove), and layered decoding of the selected text (URL, Base64,
  HTML, JWT).
- **Engagement tools** (right-click any item): search all traffic, find
  comments, find scripts, find references, analyze target (dynamic and static
  URLs, parameters), discover content (a Fuzzer attack with a directory
  wordlist), and generate a CSRF PoC (form, multipart or text/plain body, optional
  auto-submit, "Test in browser" hosts it at `http://strobes.proxy/poc/…`).
- **Highlights** (nine colours) and **notes** on any item, shown in every table.
- **Command palette** (`Ctrl+Shift+K`): every action, tab and setting; paste a
  URL to open it in Replay; `#123` jumps to a history item.
- **Hotkeys**, rebindable in Settings → Hotkeys: `Ctrl+R` send to Replay,
  `Ctrl+I` send to Fuzzer, `Ctrl+O` send to Organizer, `Ctrl+Space` send in
  Replay, `Ctrl+F` forward (in Intercept) or find (in an editor), `Ctrl+T`
  toggle intercept, `Ctrl+Shift+D/T/P/I/R` switch tabs, `Ctrl+U`/`Ctrl+H`/`Ctrl+B`
  (plus `Shift` to decode) for URL/HTML/Base64 in editors. Cmd works in place
  of Ctrl on macOS; the browser keeps a few combinations (such as Cmd+T).
- **Settings** dialog with search, per-section user/project labels, and JSON
  import/export.
- Light and dark themes; editor font size.
- **HTTP/2**: offered to browsers via ALPN and used upstream when servers
  support it (both can be switched off); Replay tabs can force HTTP/1.1. The
  protocol shows in the history (Protocol column) and Replay.
- **Notifications** (bell, top right): scans and attacks finishing, OOB
  interactions, high-severity issues, errors.
- **Detachable tabs**: right-click a top tab → Open in a new window.
- **Project picker** on start (temporary, new on disk, or a recent project, and
  optionally a settings file); Switch project from the command palette.
- **Clickjacking PoC builder** (right-click) with decoy position, opacity, zoom
  and a live preview.

## Scanning, sessions and network

- **Active scanner**: "New scan" crawls from start URLs (same host or target
  scope, link depth and page limits, skips logout/delete links, records POST
  forms without submitting them) and audits what it finds; "Do active scan" on
  any selected items audits just those. Insertion points: URL and body
  parameters, JSON values, cookies, User-Agent and Referer. Checks: SQL
  injection (error-based and confirmed boolean-based), reflected XSS, path
  traversal, server-side template injection, open redirection, response header
  injection, OS command injection (time-based, confirmed) and out-of-band
  interactions (blind SSRF) when the OOB server is on. Only scan systems you are
  authorised to test.
- **Live audit from Proxy** (Settings → Passive scanning): actively audits
  in-scope proxied requests that have parameters, as you browse.
- **Custom scan checks**: payloads plus a response regex, run for every
  insertion point during audits.
- **API scan**: import an OpenAPI 3 / Swagger 2 definition (paste, file or URL);
  every operation becomes a request with sample values and is audited.
- **Scan presets and scheduling**: Fast / Balanced / Deep, and a start time.
- **Session handling rules** (Settings → Session handling): per tool (Proxy,
  Replay, Fuzzer, Scanner) and optionally in-scope only; actions: use the cookie
  jar, set a header / cookie / parameter, run a macro and copy values (regex) from
  its last response, or check the session is valid and run the macro only when
  it isn't. **Macros** are created from selected history items and can be
  tested; the **session tracer** shows what each rule changed.
- **Compare site maps** (right-click): re-requests the selected items with a
  second session's headers and marks each response identical, similar or
  different, with a one-click diff in Comparer.

- **Passive scanner** (on by default, optionally in-scope only): cleartext
  passwords, SQL error messages, CORS origin reflection with credentials, cookie
  flags (Secure, HttpOnly, SameSite), missing HSTS / CSP / framing protection /
  nosniff, version disclosure, secrets in URLs, mixed content, stack traces,
  private IPs, email addresses, directory listings, reflected input, JWTs. It
  sends no extra traffic.
- **Cookie jar**: records cookies from proxied responses; Replay and the Fuzzer
  can apply them to outgoing requests. Editable in Settings → Sessions.
- **Upstream proxy**: http, https, socks5 or socks5h, with credentials.
- **Platform authentication** per host: Basic, Bearer, and Digest (MD5 and
  SHA-256, answering the 401 challenge automatically).
- **Client TLS certificate** (PEM certificate and key) for mutual-TLS servers.
- **Additional listeners**, optionally redirecting everything to a fixed
  host:port (forcing HTTPS upstream if needed) for clients that can't use a
  proxy.
- **WebSocket interception**: hold, edit or drop messages in either direction
  (Intercept toolbar: WS → / WS ←).

## AI (Strobes agents)

AI features run on **Strobes AI agents** and use the same sign-in as the
[Strobes CLI](https://github.com/strobes-co/strobes-agents-cli) and the
[Strobes MCP server](https://github.com/strobes-co/strobes-agents-mcp): if you
have run `strobes login`, there is nothing to set up. Otherwise use
Settings → AI (Strobes) → **Sign in to Strobes** (browser approval; the login is
saved to the shared profile store, e.g.
`~/Library/Application Support/strobes-ai/config.json`). `STROBES_URL`,
`STROBES_API_KEY` and `STROBES_ORGANIZATION_ID` work too. The same page picks the
profile and workspace.

- **Explain this** (right-click a selection, or `Ctrl+Shift+E`): a short task for
  the Strobes security assistant explaining a token, header, parameter or error.
- **AI task** (Replay → AI task…, or right-click a request): describe a goal.
  Strobes' supervisor runs it with the right agents in your workspace; its messages stream into the task view, Stop cancels
  it, and the findings it reports are imported as issues linking back to Strobes.

Agents run in Strobes, or on a [strobes-bridge](https://github.com/strobes-co/strobes-bridge)
machine attached to the workspace (needed for targets only reachable from your
network). Their traffic does not pass through this proxy. Tasks use the
workspace's AI credits.

## DOM testing

Proxy → DOM testing → "Inject DOM testing hooks": every HTML page sent to the
browser starts with a script that watches DOM XSS sinks (`innerHTML`,
`document.write`, `eval`, `setTimeout` strings, `location`, jQuery…),
`postMessage` traffic and prototype pollution. Put the canary shown on the tab
in a URL, fragment, form field or message ("Open URL with canary…"); a sink it
reaches becomes an issue. Content-Security-Policy headers are extended just
enough for the hooks to run and report; the history keeps pages as served. The
same hooks are available as a browser extension ("Extension folder…") for
Chromium's Load unpacked.

## Proxy behaviour

- **TLS**: per-host certificates signed by the CA. **TLS pass-through** tunnels
  chosen hosts untouched; hosts can be added automatically when a client rejects
  the certificate.
- **Invisible proxying** is always on: clients that aren't proxy-aware can send
  plain HTTP (routed by Host header) or TLS (routed by SNI) straight to the
  listener.
- **Response modification**: unhide hidden form fields, enable disabled fields,
  remove length limits, strip the cookie Secure flag.
- Bodies are decompressed (gzip, brotli, deflate, zstd) so they can be read and
  edited; `Content-Length` is recomputed after edits. An unedited message is
  forwarded unchanged whichever view it is shown in.
- WebSocket `permessage-deflate` is not offered upstream, so messages can be
  read as they pass.

## Projects

Without `--project`, everything lives in memory (a temporary project). Save it
from Settings → Project file; from then on it is written every few seconds
while things change and on exit. A project holds the history, WebSocket
messages, site map links, Organizer items, Replay and Fuzzer tabs, scope and the
other proxy settings. Fuzzer results are kept until the proxy exits.

## Not included

From a full commercial suite this does not yet have: a browser-driven crawler
for single-page apps, NTLM and Kerberos authentication, server-side scripted
match and replace, the Fuzzer's recursive-grep and copy-other-payload types, an installer or auto-updater, and free
and paid editions.

Limits worth knowing:

- Requests and responses are buffered in full, so streaming responses arrive
  only when complete.
- The history keeps the most recent 20,000 items, and the WebSocket history
  the most recent 20,000 messages.
- A Fuzzer attack is capped at 100,000 requests.
- The UI has no login and refuses non-local `Host`/`Origin` headers while bound
  to loopback; don't bind it to a public address.

## Layout

| File | Purpose |
| --- | --- |
| `src/main.rs` | CLI flags, startup, auto-save |
| `src/ca.rs` | Root CA, per-host leaf certificates, SPKI pin for the browser |
| `src/proxy.rs` | Listener, CONNECT/TLS termination, invisible mode, pass-through, forwarding, WebSocket relay and frame parser |
| `src/state.rs` | Flows, settings, scope, match and replace, interception queue, organizer, event log, project files |
| `src/fuzzer.rs` | Attack planning (four attack types) and execution |
| `src/scanner.rs` | Passive checks and issue definitions |
| `src/audit.rs` | Crawler, insertion points and active checks |
| `src/oob.rs` | OOB interaction server (HTTP and DNS) and payloads |
| `src/sessions.rs` | Session handling rules and macros |
| `src/wsreplay.rs` | WebSocket Replay connections |
| `src/dom.rs` | DOM testing hooks (injected script and browser extension) and reports |
| `src/ai.rs` | Strobes AI agents: sign-in, Explain this and AI tasks |
| `src/raw.rs` | Raw HTTP/1 sender for grouped and last-byte-synchronised sends |
| `src/api.rs` | UI server: JSON API, server-sent events, HAR, browser launcher |
| `src/ui/` | The UI (HTML, CSS and one script per tool), embedded in the binary |
