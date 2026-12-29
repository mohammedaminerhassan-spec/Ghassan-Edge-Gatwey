# Operations and limits

## Configuration

The parser accepts a restricted flat YAML mapping. Use one unquoted key and
value per line separated by a colon and a space. Values accept ASCII letters,
digits, dot, slash, dash and underscore. Blank lines and full-line comments
starting in column one are allowed. Unknown and duplicate keys fail startup.

| Field | Meaning |
| --- | --- |
| role | edge or agent |
| tunnel_ip | IPv4 address to bind on the edge or dial on the agent |
| tunnel_port | TLS port from 1 through 65535 |
| local_port | Loopback ingress on edge or fixed loopback origin on agent |
| workers | 1 through 64 threads per process. Start with four on both sides |
| streams_per_worker | Optional. 1 through 256 slots, default 32. Includes connecting and standby tunnels |
| idle_seconds | 1 through 3600 seconds without forwarded data before closing |
| ca | PEM trust anchor file |
| cert | PEM certificate chain file for this process |
| key | PEM private key for this process |
| peer | Exact DNS SAN of the remote certificate |

Optional tuning is local to the process. Keep the two peers on the same
protocol version. Buffer sizes can differ.

| Setting | Default | Effect |
| --- | --- | --- |
| buffer_bytes | 16384 | Power of two from 1024 to 16384 per direction |
| pool_limit_mib | unset | Reject startup if the relay pool exceeds this many MiB. Excludes TLS, stacks, kernel and other memory |
| release_tls_buffers | false | Let OpenSSL release unused record buffers, with extra allocation work |
| pin_workers | false | Bind each worker to a different allowed logical CPU. Use disjoint service cpusets when colocating processes |
| tcp_nodelay | true | Disable Nagle on gateway sockets. Measure packet overhead on slow links |
| listen_backlog | 256 | Requested TCP backlog, subject to the kernel limit |
| warm_tunnels | 2 | Outbound standby target per agent worker, bounded by free capacity |
| drain_seconds | 5 | Grace period for active streams during shutdown, 1 to 120 seconds |

Use `ghassan-edge --check FILE.yaml` to verify configuration, TLS files,
available CPU count and descriptor limit without opening a socket.
Send SIGUSR1 to request a per-worker summary on stderr. The counters cover
connections and event batches. They do not inspect HTTP contents or log bodies.
A worker notices control signals at its next iteration, normally within 250 ms.
During graceful shutdown queued and unpaired connections may be dropped.
New connection attempts can queue in Linux until the last worker exits.

Paths resolve from the working directory. Use distinct keys for each role.
Keep the signing key offline. The edge and origin application sockets use
plaintext loopback. Any process able to access the edge ingress can use it.
Restrict host access accordingly. Keep TLS listeners off the public Internet
until connection admission controls and independent review are complete.

## Capacity and failure modes

Each worker reserves two relay buffers per slot (16 KiB by default) and resets their
cursors on reuse. With four workers and 32 slots per worker the payload
capacity is 4 MiB per process. Actual RSS also depends on touched pages,
thread stacks, OpenSSL and runtime state. Budget kernel socket buffers
separately. Allow two file descriptors per slot plus listeners, epoll queues
and process overhead. Keep worker and slot limits balanced between peers.

The agent aims for two spare tunnels per worker while capacity allows.
Each worker watches the shared edge listeners only when it can accept work.
The kernel backlog may queue clients when no agent is ready. Clients should
set deadlines. A disconnected stream is never replayed. New connections
recover via agent reconnect with backoff. Idle waiting agents renew after
an hour. Timeouts use a monotonic clock with a 250 ms maintenance interval.

A local write half-close sends a TLS close notification. The reverse path
stays open to receive a reply until peer shutdown or idle expiration.
SIGINT and SIGTERM stop admission and allow active streams to drain. Handshake floods can
exhaust slots. No throughput or availability guarantee has been established.

## Next milestones

1. Extend the [local benchmark](performance.md) under sustained load, including slow readers, many concurrent
   clients, unavailable origins, asymmetric worker counts and overload.
2. Add a public HTTPS frontend with host allowlists, strict HTTP framing,
   per-route limits, access logs without secrets, WebSocket and HTTP/2.
3. Add static hosting and a separate outbound HTTP client. Benchmark against
   libcurl multi with identical payloads, TLS settings and connection reuse.
4. Add HTTP/3 and QUIC, full YAML schema validation, simdjson reads and
   yyjson writes for structured endpoints. Keep opaque payloads unparsed.
5. Measure p50, p95, p99, errors, CPU, RSS and wire bytes under sustained
   load before selecting performance targets. No DNS or FCM integration yet.
