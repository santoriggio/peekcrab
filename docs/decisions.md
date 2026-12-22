# Phase 1 decisions

Peekcrab is a LAN HTTP proxy for inspecting requests from an iPhone. This phase records the traffic. It does not decrypt TLS, and it does not store headers, bodies, or a log file.

## Proxy library

hudsucker 0.25 builds the proxy. `Proxy::builder()` will not construct a server without a certificate authority, so the process loads one even though interception is off. The connector is `with_rustls_connector(aws_lc_rs::default_provider())`, which is the provider in the 0.25 examples. `rcgen` and `rustls` are used through hudsucker's re-exports so the types match that crate.

`should_intercept_connect` and `should_intercept_tls` both return false. In hudsucker 0.25, `handle_request` runs first. A CONNECT request then upgrades, and only then does `should_intercept_connect` run. Returning false falls through to a raw TCP tunnel in `process_connect`. `should_intercept_tls` is only reached when CONNECT interception is on; it returns false as well so turning the CONNECT hook on later does not start decrypting by itself. `handle_response` is not called for CONNECT.

Plain WebSocket upgrades also skip `handle_response`. They get no status line in this phase.

## Certificate authority

Files live in `ca/`: `peekcrab-ca.cer` is PEM (hudsucker parses it with `Issuer::from_ca_cert_pem`) and `peekcrab-ca.key` is the private key. The directory is mode `0700` and the key is mode `0600`. Those modes are set again with `set_permissions` because a Unix create mode is masked by umask. Both files present: load them. Neither present: generate an ECDSA P-256 CA (`PKCS_ECDSA_P256_SHA256`), common name `peekcrab`, key usage cert-sign and CRL-sign. Validity starts yesterday and ends 365 days later, so a skewed clock still accepts it and the lifetime stays one year. One file without the other is an error and the existing file is left in place. Delete `ca/` to rotate. `ca/` is gitignored, which also covers the `.cer` name.

## Listen address and a busy port

The socket passed to `with_listener` is `0.0.0.0:port`. Startup prints that address and the LAN address. The LAN address is the source of a UDP connect to `1.1.1.1:80`, which does not send a packet. It follows the default route, so a VPN can win over Wi-Fi. If the lookup fails, startup says the LAN address is unavailable and still listens.

On macOS, binding `0.0.0.0:port` can succeed while another process already holds `127.0.0.1:port`. Loopback connections then stay with the other process. The process binds `127.0.0.1:port` first, drops that socket, then binds `0.0.0.0:port` and keeps it. `AddrInUse` on either bind prints `error: port {port} is already in use` and exits 1. A listener on some other specific LAN address is not probed.

`with_addr` was not used. The builder would own the bind, the loopback probe would be a second socket, and a busy port would show up as hudsucker's startup error.

## Who may connect

`handle_request` allows loopback (`IpAddr::is_loopback`) and each `--allow` address. Anyone else gets an empty `403`. Each rejected IP is printed once, `rejected {ip}`, on stderr. There is no request line for that client. The allowlist is enforced before the proxy is reachable on the LAN: earlier commits listened on `127.0.0.1` only.

## Request lines

Allowed CONNECT is logged in `handle_request` as `CONNECT | host:port | -`. Other allowed requests are remembered on the handler and logged from `handle_response` as `METHOD | URL | status`. `handle_error` logs the same shape with status 502 and still emits the tracing error. The separator is ` | `.

Only the status is colored, and only when stdout is a terminal: 2xx green, 3xx cyan, 4xx yellow, 5xx red. `-` and 1xx stay plain. The handler value for one request/response pair is not shared with the next request: hudsucker clones it per request, and the in-flight method and URL sit on that clone. The reject set is an `Arc<Mutex<HashSet>>` so the "print once" memory is shared.

## Errors

`tracing-subscriber` writes to stderr. The filter is `RUST_LOG` when that variable is set and valid. Otherwise it is `error`, so tunnel failures are visible without hudsucker's debug noise. Request lines stay on stdout.

# Phase 2 decisions

Phase 2 decrypts HTTPS with the CA from phase 1. Headers, bodies, and a log file stay out of scope.

## CA location

`ca/` is resolved from `CARGO_MANIFEST_DIR`, not the process working directory. Peekcrab is a repo-local tool. Starting it from another directory must still load and create the same CA.

## TLS interception

`should_intercept_connect` returns true unless `--bypass` matches the CONNECT hostname. `should_intercept_tls` returns true. hudsucker then terminates TLS with a certificate signed by the CA and forwards the inner HTTP request. The inner URI is rewritten to an absolute `https://` URL, and the existing response path prints `METHOD | URL | status`.

Every CONNECT is still printed in `handle_request`. The status is `-` when the host will be decrypted and `bypass` when it will be tunneled. A WebSocket upgrade also skips `handle_response`, so `handle_request` prints `METHOD | URL | -` when `Connection` contains `Upgrade` and `Upgrade` contains `websocket`. After decryption that URL is `https://…`. The default WebSocket handler forwards frames. `with_rustls_connector` already installs the same verifying rustls config as the WebSocket connector, so `wss` needs no extra handler.

## HTTP/1.1

Peekcrab depends on hudsucker 0.25 with default features. The `http2` feature is off. `RcgenAuthority` then advertises only `http/1.1` in ALPN. A test reads that list from the generated server config. A client that offers only `h2` cannot finish the handshake.

## Upstream certificates

The proxy keeps `with_rustls_connector`. That client config trusts the webpki roots and verifies the origin certificate. A bad origin certificate fails the forward and prints status 502.

## Bypass

`--bypass` is repeatable. The CONNECT hostname is compared case-insensitively, without the port. An exact name matches only that host. `*.example.com` matches one or more labels under `example.com`, including `a.b.example.com`, and does not match the apex. An empty pattern, a bare `*`, and a pattern whose remainder contains `*` are rejected at startup. A matching host returns false from `should_intercept_connect`, and hudsucker copies the bytes through after peeking the first four.

## Client certificate rejection

hudsucker 0.25 does not call the HTTP handler when the client rejects the generated certificate. It logs `Failed to establish TLS connection` inside `process_connect`. That task is spawned from the instrumented `proxy` span, whose `uri` field is the CONNECT target. The default filter is `error,hudsucker=info` so that INFO span is recorded and the fmt layer prints it. curl through the proxy without trusting the CA printed `uri=example.com:443` on that error line and no other hudsucker lines. No custom tracing layer was added. The README tells the user to pass that host to `--bypass`.

# Config file decisions

This phase adds an optional `peekcrab.toml`. Session logs, `--raw`, hot reload, and a `--config` path stay out of scope.

## File location

`peekcrab.toml` is resolved from `CARGO_MANIFEST_DIR`, the same crate-root rule as `ca/`. Starting peekcrab from another directory still reads the repo file. The file is optional and gitignored. `peekcrab.example.toml` is committed with comments and no secrets.

## Keys and precedence

The file is a flat TOML table with `port`, `allow`, and `bypass`. `allow` and `bypass` use the same values as the matching flags. A missing key keeps the current default: port 8080 and empty lists. `--port` replaces the file port. `--allow` and `--bypass` append to the file lists, file entries first. Precedence is CLI, then file, then default.

`--port` is `Option<u16>` so an omitted flag is distinct from `--port 8080`. The default is applied after the file is read.

## Validation

`serde` deserializes the file with `deny_unknown_fields`. Invalid TOML, a wrong type, a port outside `u16`, an `allow` entry that is not an IP, an unknown key, or a bypass pattern that `Bypass::parse` rejects prints `error:` and exits 1. Bypass errors say `invalid bypass host` so a file value is not labeled `--bypass`.

## Startup

After the listener binds, peekcrab prints whether `peekcrab.toml` was loaded, then the effective port, allow list, and bypass list, then the existing listen line. A new key later is a field on `FileConfig`, a default, a merge rule, and a line in the example file.

# Phase 3 decisions

Phase 3 writes one JSONL session log per run. Request and response bodies stay out of scope.

## File

`logs/` is resolved from `CARGO_MANIFEST_DIR`, the same crate-root rule as `ca/` and `peekcrab.toml`. The directory is mode `0700` and each file is mode `0600`. Those modes are set again with `set_permissions` because a Unix create mode is masked by umask. The file name is the UTC start time, `YYYY-MM-DDTHH-MM-SSZ.jsonl`. A second start in the same second appends `-2`, `-3`, and so on. If the directory or file cannot be created, peekcrab prints `error:` and exits 1. `logs/` is gitignored.

## Record

Each request is one JSON object: `timestamp` (RFC 3339 UTC of `handle_request`), `client_ip`, `method`, `url`, `status`, `duration_ms`, `request_headers`, and `response_headers`. Headers are arrays of `{name, value}` so repeated headers stay repeated. `HeaderMap::iter` yields one pair per value; its order is not wire order. A bypassed CONNECT adds `"bypass": true`. A WebSocket upgrade uses `"status": null`. CONNECT is logged as 200 with empty response headers, matching the empty CONNECT response hudsucker returns. Rejected clients are logged as 403. An upstream forward failure is logged as 502.

hudsucker 0.25 does not call `handle_response` for CONNECT or WebSocket upgrades, so those lines cannot carry the real response headers. CONNECT and WebSocket `duration_ms` is handler time, not tunnel lifetime.

## Writer

Handler clones send lines on a `std::sync::mpsc` channel. `send` does not wait. A dedicated thread writes and flushes each line, so disk I/O stays off the proxy tasks. A write failure after startup prints once on stderr and does not stop the proxy.

Ctrl+C uses the existing graceful shutdown. `proxy.start()` can return while CONNECT or WebSocket tasks spawned by hudsucker still hold handler clones. Waiting for every sender to drop would hang. After `start` returns, peekcrab sends a `Shutdown` message. The writer drains lines already queued, flushes, and exits. Later sends from leftover tunnels are ignored.

## Masking

Masking is on by default and applies to the session log, the stdout URL, and default stderr lines. `--raw` turns it off, prints a startup warning, and is CLI only. `peekcrab.toml` still rejects a `raw` key.

Secret headers become `***`. Query and fragment values are replaced and the key is kept. Matching is ASCII case-insensitive. Exact query names include `token`, `access_token`, `refresh_token`, `code`, `key`, `password`, `sig`, and `jwt`. Any header or parameter whose name contains `token`, `secret`, `password`, `apikey`, `api-key`, `api_key`, `session`, `signature`, `cookie`, or `auth` is also masked. URL masking is done on the string so relative values such as `/cb?code=...` and fragments such as `#access_token=...` still work. Userinfo is replaced with `***`.

Masking does not cover secrets in the URL path, header values whose names match none of those rules, or `RUST_LOG=debug` output. Debug lines can print request details that the default stderr masker does not rewrite.
