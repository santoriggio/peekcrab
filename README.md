# peekcrab

Peekcrab is an HTTP proxy for macOS. It prints one line for each request from an iPhone on the same Wi-Fi. HTTPS is tunneled and not decrypted.

## Run

```sh
cargo run -- --port 8080 --allow 192.168.1.50
```

`-p` / `--port` defaults to 8080. Repeat `--allow` for each client IP. Loopback is always allowed, so the Mac can call the proxy without listing itself.

Startup prints the listen address and the LAN address:

```text
peekcrab listening on 0.0.0.0:8080 (LAN 192.168.1.20:8080)
```

On the iPhone, set the Wi-Fi HTTP proxy to that LAN IP and port. If the lookup fails, the line says `LAN address unavailable`.

If something is already listening on that port, including on `127.0.0.1` only, peekcrab exits with:

```text
error: port 8080 is already in use
```

## What is printed

Each allowed request is one line on stdout:

```text
GET | http://example.com/ | 200
CONNECT | example.com:443 | -
```

When stdout is a terminal, the status is colored: 2xx green, 3xx cyan, 4xx yellow, 5xx red. `CONNECT` has no status, so it stays plain.

A client that is not allowed gets an empty HTTP 403. Its address is printed once on stderr:

```text
rejected 192.168.1.50
```

Tunnel failures go to stderr through tracing. The default filter is `error`. Set `RUST_LOG` to change it.

## Certificate

The first run creates `ca/peekcrab-ca.cer` (PEM) and `ca/peekcrab-ca.key`. The directory is mode `0700` and the key is mode `0600`. This phase does not install that CA on the phone and does not use it to decrypt. Delete `ca/` to generate a new certificate.
