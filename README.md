# peekcrab

Peekcrab is an HTTP proxy for macOS. It prints one line for each request from an iPhone on the same Wi-Fi. HTTPS is decrypted with a local certificate authority.

## Run

```sh
cargo run -- --port 8080 --allow 192.168.1.50
```

`-p` / `--port` defaults to 8080. Repeat `--allow` for each client IP. Loopback is always allowed, so the Mac can call the proxy without listing itself. Repeat `--bypass` for each host that must stay encrypted; see [Pinned hosts](#pinned-hosts). `--raw` turns off secret masking; see [Session log](#session-log).

Optional settings can live in `peekcrab.toml` next to `Cargo.toml`. Copy `peekcrab.example.toml` to start. The file is gitignored. A missing file or a missing key keeps the defaults. `--port` replaces the file port. `--allow` and `--bypass` add to the file lists. Invalid TOML, a bad value, or an unknown key prints `error:` and exits.

Startup prints whether the file was loaded, the effective settings, the listen address, the LAN address, and the session log path:

```text
peekcrab config: loaded peekcrab.toml
peekcrab settings: port 8080, allow [192.168.1.50], bypass []
peekcrab listening on 0.0.0.0:8080 (LAN 192.168.1.20:8080)
peekcrab log: /Users/you/peekcrab/logs/2026-12-22T09-16-00Z.jsonl
```

If `peekcrab.toml` is absent, the first line is `peekcrab config: peekcrab.toml not found, using defaults`.

On the iPhone, set the Wi-Fi HTTP proxy to that LAN IP and port. If the lookup fails, the line says `LAN address unavailable`.

If something is already listening on that port, including on `127.0.0.1` only, peekcrab exits with:

```text
error: port 8080 is already in use
```

## What is printed

Each allowed request is one line on stdout:

```text
CONNECT | example.com:443 | -
GET | https://example.com:443/ | 200
GET | http://example.com/ | 200
GET | https://example.com:443/socket | -
CONNECT | pinned.example:443 | bypass
```

A decrypted CONNECT ends in `-`. A `--bypass` CONNECT ends in `bypass` and is not followed by decrypted request lines. A WebSocket upgrade ends in `-` because the proxy does not see its response status. The upgrade URL is the `http://` or `https://` address the proxy received. After decryption that address includes the CONNECT port.

Query secrets on those lines are replaced with `***` unless `--raw` is set.

When stdout is a terminal, a numeric status is colored: 2xx green, 3xx cyan, 4xx yellow, 5xx red. `-` and `bypass` stay plain.

A client that is not allowed gets an empty HTTP 403. Its address is printed once on stderr:

```text
rejected 192.168.1.50
```

Tunnel failures go to stderr through tracing. The default filter is `error,hudsucker=info`. Set `RUST_LOG` to change it. URLs on the default stderr lines are masked the same way as stdout.

## Session log

Each run writes one JSONL file in `logs/` next to `Cargo.toml`. The directory is mode `0700` and the file is mode `0600`. `logs/` is gitignored. The file name is the UTC start time, for example `2026-12-22T09-16-00Z.jsonl`. If peekcrab cannot create that directory or file, it prints `error:` and exits.

Each request is one JSON object: start timestamp, client IP, method, URL, status, duration in milliseconds, and the request and response headers. Repeated headers stay repeated. A bypassed CONNECT sets `"bypass": true`. A WebSocket upgrade uses `"status": null` because the proxy does not see the upgrade response. Bodies are not recorded.

```json
{"timestamp":"2026-12-22T09:16:00.123Z","client_ip":"192.168.1.50","method":"GET","url":"https://api.example.com/v1/me?access_token=***","status":200,"duration_ms":42,"request_headers":[{"name":"authorization","value":"***"}],"response_headers":[{"name":"set-cookie","value":"***"}]}
```

Masking is on by default. It replaces `Authorization`, `Cookie`, `Set-Cookie`, API key headers, and any header or query name that contains `token`, `secret`, `password`, `apikey`, `api-key`, `api_key`, `session`, `signature`, `cookie`, or `auth`. It also masks `sig`, `jwt`, URL userinfo, relative `Location` values such as `/cb?code=...`, and `key=value` pairs in a fragment. `--raw` disables masking and prints `peekcrab warning: --raw disables secret masking`. `--raw` cannot be set in `peekcrab.toml`.

Masking does not cover secrets in the URL path, header values whose names match none of those rules, or `RUST_LOG=debug` output.

## Certificate

The first run creates `ca/peekcrab-ca.cer` (PEM) and `ca/peekcrab-ca.key` next to the crate, not in the current directory. The directory is mode `0700` and the key is mode `0600`. Delete `ca/` to generate a new certificate.

Only `ca/peekcrab-ca.cer` goes to the iPhone. Never copy `ca/peekcrab-ca.key`.

### Install the CA on iPhone

1. Copy `ca/peekcrab-ca.cer` to the iPhone with AirDrop, Mail, or Files. Do not copy the `.key` file.
2. Open the certificate. iOS shows Profile Downloaded.
3. Open Settings → General → VPN & Device Management, select the peekcrab profile, and tap Install. Enter the passcode.
4. Open Settings → General → About → Certificate Trust Settings and turn on full trust for peekcrab. HTTPS decryption fails until this switch is on.

### Remove the CA from iPhone

1. Open Settings → General → About → Certificate Trust Settings and turn off full trust for peekcrab.
2. Open Settings → General → VPN & Device Management, select the peekcrab profile, and tap Remove Profile. Enter the passcode.
3. Confirm the peekcrab certificate is gone from Certificate Trust Settings.

## Pinned hosts

Some apps pin a certificate and reject the peekcrab CA. Other HTTPS sites still work. The failing host shows up on stderr:

```text
ERROR proxy{version=HTTP/1.1 method=CONNECT uri=example.com:443 client_addr=192.168.1.50:54321}:process_connect: hudsucker::proxy::internal: Failed to establish TLS connection error=received fatal alert: UnknownCA
```

`uri=` is the CONNECT host and port. Stop peekcrab and start it again with that host:

```sh
cargo run -- --port 8080 --allow 192.168.1.50 --bypass example.com
```

`--bypass example.com` matches that host only. `--bypass '*.example.com'` matches subdomains such as `www.example.com`, including nested names, and does not match `example.com`. Matching ignores case and the port. The same patterns work in the `bypass` list in `peekcrab.toml`. A bypassed host is tunneled without decryption, so the pinned app can use its own certificate. Its CONNECT line ends in `bypass`.
