# Operations and limits

## Configuration

The parser accepts a restricted flat YAML mapping. Use one unquoted key and
value per line separated by a colon and a space. Values accept ASCII letters,
digits, dot, slash, dash and underscore. Blank lines and full-line comments
starting in column one are allowed. Unknown and duplicate keys fail startup.

| Field | Meaning |
| --- | --- |
| role | edge or agent |
| tunnel_ip | IPv4 address **or DNS hostname** to bind on the edge or dial on the agent (resolved on every dial/bind, so DNS changes are picked up on reconnect) |
| ingress_ip | Optional (default `127.0.0.1`). Edge: public ingress bind host/IP-or-DNS (set `0.0.0.0` for direct public exposure without nginx). Agent: origin host (loopback by default, LAN host allowed) |
| fallback_ip | Optional second tunnel host (IP or DNS) tried when the primary is unreachable |
| expected_ip | Optional IPv4 pin for dialing/bind candidates. A name resolving elsewhere (collision/hijack) is skipped in favour of fallback. Mainly for agents; on the edge only when binding one specific address |
| dns_server | Optional explicit resolver IPv4 queried directly (UDP/53, A records) instead of the system resolver. Empty = system resolver |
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
| max_handshakes | streams_per_worker | Edge only. Maximum simultaneous unauthenticated TLS handshakes per worker |
| listen_backlog | 256 | Requested TCP backlog, subject to the kernel limit |
| warm_tunnels | 4 | Outbound standby target per agent worker, bounded by free capacity |
| tls_tickets | false | Opt-in TLS 1.3 session tickets (edge issues 2, agent offers the last ticketed session). Cheaper reconnects on lossy links, at the cost of resumable-session lifetime. Set it on both peers or not at all; the agent ignores sessions without a ticket |
| drain_seconds | 5 | Grace period for active streams during shutdown, 1 to 120 seconds |
| udp_port | 0 (disabled) | Mux only. Dual role like local_port: edge UDP ingress port, agent UDP origin port. One pseudo-stream per client address, idle-closed after 120 s. Carries QUIC/HTTP3, DNS-over-UDP, WireGuard datagrams |
| window_kb | 64 | Mux only. Per-stream flow-control window (16..1024 KiB). Worst-case buffering per stream is roughly this plus one frame; lower it on memory-tight hosts, raise it on fast LANs |

There is no HTTP frontend in this repository (removed: it was application
code, not tunnel). Serve HTTP from your origin app behind the tunnel.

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

The agent aims for four spare tunnels per worker (warm_tunnels) while capacity allows, so a request burst does not wait on a fresh handshake.
Each worker watches the shared edge listeners only when it can accept work.
The kernel backlog may queue clients when no agent is ready. Clients should
set deadlines. A disconnected stream is never replayed. New connections
recover via agent reconnect with backoff. Idle waiting agents renew after
an hour. Timeouts use a monotonic clock with a 250 ms maintenance interval.

A local write half-close sends a TLS close notification. The reverse path
stays open to receive a reply until peer shutdown or idle expiration.
SIGINT and SIGTERM stop admission and allow active streams to drain. Set max_handshakes below streams_per_worker on the edge to
bound the slots consumed by incomplete TLS handshakes. At the limit, that
worker pauses tunnel admission until a handshake succeeds, fails or times out.
This does not protect the upstream link or guarantee admission during floods. No throughput or availability guarantee has been established.

## Example profiles

For a compact VM, edit the worker and slot values in both examples and add
the optional settings below. Avoid duplicate keys. This reserves 256 KiB
of payload buffers per process. It does not bound total RSS.

```yaml
workers: 1
streams_per_worker: 32
buffer_bytes: 4096
pool_limit_mib: 1
release_tls_buffers: true
warm_tunnels: 2
```

For bulk transfers start with 16 KiB buffers. For dedicated hosts with
disjoint CPU sets, try pin_workers and compare against the default. Use
the [local benchmark](performance.md) to test candidate settings.

## Next milestones

1. Test WAN loss and sustained overload on dedicated machines.
2. Add public HTTPS termination, route policies and rate limiting.
3. Measure the HTTP client against libcurl multi on equivalent workloads.
4. Evaluate HTTP/2, HTTP/3 and QUIC. Add application-specific FCM delivery
   only with dedicated server credentials and authorization controls.
