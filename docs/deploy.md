# Public tunnel pilot (Linux)

This is an administrator-provisioned reverse tunnel. It is not yet a public
self-service SaaS. Never offer arbitrary users the same edge configuration or
agent certificate. Run one isolated edge instance per customer service until
tenant-aware routing is implemented.

## 1. Public edge

Obtain an Internet-reachable Linux server with a public IPv4 address and
register your DNS zone (for example, ghassanteam.ma, if you own it). Create an
A record for each hostname or a wildcard A record at your DNS provider.
The executable does not register domains, publish DNS records, or allocate IPs.

On both edge and agent, compile with GCC 14 or a compatible C++23 compiler,
OpenSSL 3 development libraries and Make:

    make build/ghassan-mux

Install the executable on each Linux machine. For each service create a private
CA and a unique edge and agent certificate with explicit DNS SAN identities.
Keep the CA signing key offline; copy only the CA certificate and the
appropriate endpoint's own certificate/private key. The test CA is not suitable
for external use. Use distinct edge/agent SANs and separate CAs per tenant
during the pilot; protect private keys with filesystem permissions.

Configure the server using config/mux-edge.yaml as a reference:
- tunnel_ip: 0.0.0.0, tunnel_port: a unique public TCP port.
- ingress_ip: 127.0.0.1, local_port: a unique loopback TCP port.
- peer: exact DNS SAN of that service's authorized agent.
- public_domain: registered host, status_seconds: 5.
- workers: 1 (mux is currently single reactor); streams_per_worker limits
  simultaneous streams per tunnel and pending/accepted tunnel count.
- tls_tickets: false for this pilot.

Keep TCP ingress on loopback. Open only the tunnel listener and public HTTPS
ports in the edge firewall. Run as an unprivileged service account; a high
tunnel port does not require root. TLS private keys must not be world-readable.

## 2. Public HTTP and WebSocket

Run nginx on the public server to handle HTTPS and route hostnames. Use
scripts/assign-domain.sh as an administrator to reserve a label and ingress
port and generate a configuration example. Set GHC_ZONE to your registered
zone. The registry is local and concurrency-safe; it does not update DNS or
prove domain ownership. Use your DNS provider and a public CA/ACME client
to provision and renew certificates before enabling the server block.
Declare the Upgrade map once; reject unmatched hosts in the default
virtual server and validate nginx configuration before reload.

One public IP may serve multiple HTTPS domains. Custom domains require a
separate ownership check and certificate before the administrator routes them.

## 3. Agent

Configure config/mux-agent.yaml with the actual edge hostname, public tunnel
port, own credentials, exact edge DNS SAN in peer, and the local service
address/port in ingress_ip/local_port. The public_domain field is a display
label, not proof of DNS assignment. Leave expected_ip/fallback_ip unset unless
you deliberately pin a stable address. The origin needs no incoming port.

    ./build/ghassan-mux --check /path/to/agent.yaml
    ./build/ghassan-mux /path/to/agent.yaml

On an interactive terminal the periodic status is colored. ONLINE means at
least one authenticated tunnel, not a guarantee that the public website,
certificate, or origin is healthy. WAITING means there are no active TLS
tunnels. The startup log shows resolved edge IPv4 addresses and successful
handshakes show the actual remote IP and TLS cipher. Send SIGUSR1 for a status
snapshot. Counters are streams, outgoing protocol frames and payload bytes;
the tunnel transports opaque traffic and cannot infer HTTP requests, URLs,
status codes or methods. Obtain those from nginx access logs. Ping RTT is a
tunnel keepalive measurement (0 before a reply or below millisecond resolution).

## 4. Check externally

From a different network, query public DNS, request the HTTPS hostname, test
a WebSocket upgrade and disconnect/reconnect the agent. Check endpoints with
both valid and invalid credentials. Verify certificate renewal and monitor
public ingress, connection count, resource usage and errors before onboarding
any users. UDP is opt-in, forwarded over TLS/TCP, and needs a separate public
UDP listener and origin. It is not a native QUIC transport.

## Remaining platform work

Native Windows executable, asynchronous DNS/IPv6, native QUIC and HTTP/2
tunnel fallback, automated certificate issuance/rotation/revocation,
tenant-aware routing and enrollment, distributed edge availability, DNS
authority/control API, public endpoint health checks, metering/billing, abuse
protection and independently validated Internet load/security tests are still
required for a Cloudflare-class hosted service. The current DNS resolver is
IPv4-only, the explicit resolver uses plaintext DNS, and mTLS verifies the
configured peer DNS SAN independently of DNS resolution. The fallback host is
tried on immediate dial failure, not a guaranteed failover after asynchronous
connect failure. Do not claim feature parity or production readiness.
