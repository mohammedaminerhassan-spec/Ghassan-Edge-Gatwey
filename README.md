# Ghassan Edge Gateway

A Linux C++23 reverse tunnel for GhassanStore. Version 0.3.1 forwards a
single fixed TCP service over mutually authenticated TLS 1.3. Keep it on a
trusted test network. Public hosting requires additional work.

Optional `tls_tickets: true` on both peers lets the agent resume TLS 1.3
sessions instead of paying a full handshake per reconnect (off by default;
see operations.md). Builds and tests run in CI only (`.github/workflows`).

**This project is a tunnel, not a web/backend framework.** It never parses
your application protocol; it carries bytes (TCP streams and UDP datagrams,
mux mode) between a public edge and your existing origin. Through that one
transport your untouched origin can serve HTTP/1.1, HTTP/2, HTTP/3 (UDP),
WebSocket, SSH, RDP, SMB, DNS-over-UDP, WireGuard — anything TCP/UDP.
Design targets, in order: fewest connections (a single pooled tunnel can
carry every stream), lowest RAM (bounded slots, 64 KiB per-stream window
by default), then throughput. There is no HTTP server, no Boost/Asio and
no application code in this repository — only the two tunnel binaries.

## Choose a data path

- **Mux tunnel (`ghassan-mux`, nouveau)**. Streams TCP multiplexés sur un
  pool de connexions TLS persistantes (frames + flow-control par stream) :
  une seule poignée de connexions pour des milliers de requêtes, idéal
  4G/5G/Wi-Fi. Même config/certificats que ci-dessous (`config/mux-*.yaml`),
  test : `tests/mux.py`. Tunnel public réel : [docs/public.md](docs/public.md).

- **TCP tunnel**. Forward a fixed service without parsing its payload. Use
  this path for streaming and transparent WebSocket upgrades.
Both paths are pure tunnels (raw TCP/UDP relay inside mTLS). Whatever
speaks above them — your web app, SSH, a game server — stays your app.

## Run the integration suite

Install GCC 14 or a compatible C++23 compiler, Make, OpenSSL 3 development
headers, the openssl CLI and Python 3.10+. The runtime only needs the C++
runtime, Linux and OpenSSL. Run from the repository root.

```sh
make test
```

The suite generates temporary keys, starts an HTTP echo origin, runs both
roles on random loopback ports and checks authorization, concurrent transfers,
12 simultaneous persistent HTTP clients on a single worker, a stalled upload,
TCP half-close, idle expiration and recovery after restarting the edge.
The negative tests intentionally reject invalid settings and TLS identities.

## Try it locally

Run these commands once from the repository root.

```sh
make
sh scripts/local-certs.sh
```

Start each line in a separate terminal from the repository root. Use a test
backend on port 9000 or the documentation server shown below.

```sh
python3 -m http.server 9000 --bind 127.0.0.1 --directory docs
(cd build/dev && ../ghassan-edge ../../config/edge.yaml)
(cd build/dev && ../ghassan-edge ../../config/agent.yaml)
curl --fail http://127.0.0.1:8080/operations.md
```

The demo keys expire after one day. The script refuses to overwrite an existing
build/dev directory. Never ship these keys. Stop each process with Ctrl+C.

## Architecture

The agent opens outbound TLS connections to the edge. The edge verifies the
agent certificate before accepting an application connection. A one-byte G
marker tells the agent to connect to its fixed loopback origin. The peers
then forward bytes in both directions. Each stream uses a dedicated TLS
connection. HTTP keep-alive can carry many requests on one stream.

Each worker has its own Linux epoll queue and bounded set of reusable slots.
Connect, handshake, pairing and bidirectional relay share a nonblocking event
loop. A worker with 32 slots can serve up to 32 active streams when both
peers have sufficient capacity. Pending handshakes and standby connections
share this limit. This is a capacity setting, not a throughput measurement.

The [performance report](docs/performance.md) contains paired measurements,
raw data and reproducible instructions. Run `make check` for the compact and
multiworker tests and `make bench` for a loopback throughput test.

See [operations](docs/operations.md) for limits, configuration and next steps.

## Public tunnel pilot and live terminal

See [deployment guide](docs/deploy.md) for DNS, HTTPS, isolated customer
instances, credentials and external verification. Build the pooled C++23 Linux
binary with `make build/ghassan-mux`. Run `ghassan-mux --check CONFIG.yaml`
before starting it. The mux example configurations show live connection state
every five seconds; SIGUSR1 requests a snapshot. Counters measure tunnel
streams, frames and payload bytes, not HTTP request counts.
