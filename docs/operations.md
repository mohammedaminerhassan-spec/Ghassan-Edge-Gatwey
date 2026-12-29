# Operations and limits

## Configuration

The parser accepts a restricted flat YAML mapping. Use one unquoted key and
value per line separated by a colon and a space. Values accept ASCII letters,
digits, dot, slash, dash and underscore. Blank lines and full-line comments
starting in column one are allowed. Unknown and duplicate keys fail startup.

| Required field | Meaning |
| --- | --- |
| role | edge or agent |
| tunnel_ip | IPv4 address to bind on the edge or dial on the agent |
| tunnel_port | TLS port from 1 through 65535 |
| local_port | Loopback ingress on edge or fixed loopback origin on agent |
| workers | 1 through 64 threads per process. Start with four on both sides |
| idle_seconds | 1 through 3600 seconds without forwarded data before closing |
| ca | PEM trust anchor file |
| cert | PEM certificate chain file for this process |
| key | PEM private key for this process |
| peer | Exact DNS SAN of the remote certificate |

Paths resolve from the working directory. Use distinct keys for each role.
Keep the signing key offline. The edge and origin application sockets use
plaintext loopback. Any process able to access the edge ingress can use it.
Restrict host access accordingly. Keep TLS listeners off the public Internet
until connection admission controls and independent review are complete.

## Capacity and failure modes

A worker handles one active TCP stream with two 16 KiB buffers. Four active
streams use 128 KiB of relay buffer capacity plus thread stacks, OpenSSL,
kernel buffers and runtime state. The kernel listen backlog can queue clients
when no agent is ready. Clients should set deadlines. A disconnected stream
is never replayed. New connections recover via agent reconnect with backoff.
Idle waiting agents renew after an hour. Half-close and graceful draining
are incomplete. TLS handshake floods can exhaust workers. No throughput,
memory ceiling or availability guarantee has been established.

## Next milestones

1. Replace per-stream threads with a bounded epoll reactor. Exercise slow
   readers, TLS shutdown, origin outages, idle expiry and overload.
2. Add a public HTTPS frontend with host allowlists, strict HTTP framing,
   per-route limits, access logs without secrets, WebSocket and HTTP/2.
3. Add static hosting and a separate outbound HTTP client. Benchmark against
   libcurl multi with identical payloads, TLS settings and connection reuse.
4. Add HTTP/3 and QUIC, full YAML schema validation, simdjson reads and
   yyjson writes for structured endpoints. Keep opaque payloads unparsed.
5. Measure p50, p95, p99, errors, CPU, RSS and wire bytes under sustained
   load before selecting performance targets. No DNS or FCM integration yet.
