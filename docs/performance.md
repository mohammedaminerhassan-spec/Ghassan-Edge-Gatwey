# Measuring the encrypted forwarding path

A closed-loop local test sends the same HTTP/1.1 GET over established TCP
connections. Each response is checked byte for byte. A C++ origin returns a
fixed 200 response with a two-byte body. The driver allows one outstanding
request per connection and does 100 warmup requests per connection. Both
gateway processes run real OpenSSL TLS 1.3 with mutual verification.
Timing includes the driver, loopback TCP, edge, tunnel, agent and origin.
It excludes connection setup, DNS, a public TLS frontend and database work.
A closed-loop load test does not simulate an open arrival stream.

## Recorded comparison

Linux x86-64 shared execution environment, 9 logical CPUs exposed, GCC 14.2,
-O3 -DNDEBUG, OpenSSL 3.5.10. One worker per gateway process. The two
processes and the load driver used disjoint CPU sets, without exclusive use
of the host. [Raw CSV](../bench/loopback.csv) contains six trials of 10,000
measured requests per binary and client count. Trial order alternated.
Reference is c390024 and the measured core is 6509d99, before adding the
optional HTTP frontend and the admission cap. Each cell is a median of six trials.

| Build | Clients | RPS | p50 µs | p95 µs | p99 µs | CPU µs/request | RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.2 | 1 | 3420 | 133 | 891 | 2613 | 180 | 14658 |
| 0.3 | 1 | 5153 | 107 | 588 | 1343 | 120.5 | 14244 |
| 0.2 | 16 | 16265 | 620 | 2669 | 4863 | 79.5 | 16460 |
| 0.3 | 16 | 18626 | 567 | 2118 | 3651 | 67.5 | 16232 |

With 16 clients, the new build ranged from 12,412 to 25,742 RPS. The old
build ranged from 11,881 to 19,879. Two of six paired trials favored the
old build. Scheduling noise is substantial. Do not extrapolate a production
capacity limit or global ranking from this run.

CPU is the change in summed user and system ticks of edge and agent divided
by completed requests. RSS is summed resident pages at the end of the timed
interval, including double-counted shared pages. It excludes kernel socket
buffers. Latency uses a monotonic clock from request send to verified response.
Trial percentiles are nearest rank. The raw times are subject to clock and
scheduler resolution. Requests per second are rounded to the nearest integer.

## Reproduce from a checkout with history

```sh
make build/ghassan-edge build/traffic
mkdir -p build/ref
git archive c390024 src Makefile | tar -x -C build/ref
make -C build/ref
cp build/ref/build/ghassan-edge build/reference
python3 bench/run.py build/reference build/ghassan-edge --repeat 6 --requests 10000 --isolate > build/ab.csv
python3 bench/summary.py build/ab.csv
```

Omit --isolate on a host with fewer than 2 × workers + 2 available CPUs.
For deployment tests increase duration and repeat under representative load.
Use separate machines, realistic payloads, slow receivers, loss and churn
before adopting settings. Try --set 'buffer_bytes: 4096' on the new binary
for memory-constrained deployments. A lower buffer size can increase syscalls
and TLS records for large payloads.

## Reconnect churn is a different cost

The closed-loop driver above reuses established connections, so it does not
measure handshake cost. On mobile links (4G/5G, carrier NAT, radio wakeups)
reconnect churn dominates: `tls_tickets: true` (both peers) lets the agent
offer its last ticketed TLS 1.3 session and skip most of the handshake, and
`warm_tunnels` (default 4 per worker) keeps standby tunnels ready so bursts
do not wait for one. Measure churn separately with short-lived connections
before enabling tickets; sessions without a ticket are never offered.

## Choosing a build

Portable builds are the default. For local builds on the target machine,
CMake accepts -DGHASSAN_IPO=ON and -DGHASSAN_NATIVE=ON with Release. Native
instructions can make the executable incompatible with another CPU.
Measure each option separately. No sysctl, firewall, NIC or host-wide CPU
settings are modified by the application.
