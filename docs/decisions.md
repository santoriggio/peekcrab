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
