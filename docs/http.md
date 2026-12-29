# Optional HTTP frontend

The default build runs just the encrypted TCP tunnel. To offload a landing
page and check liveness without starting an origin connection, add the
`ghassan-http` process on the same machine as the edge. It binds only
127.0.0.1. Keep both local listeners on trusted machines. No public TLS
listener or DNS record is created by this example.

## Build and test

On Ubuntu 24.04 use a C++23 compiler, CMake, OpenSSL development files,
Python 3, Git and Boost headers (libboost-dev, Boost 1.81 or later).
Configuration fetches pinned simdjson v3.12.3 and yyjson 0.12.0 sources.
For offline builds pass `-DFETCHCONTENT_SOURCE_DIR_SIMDJSON=/path/to/simdjson`
and `-DFETCHCONTENT_SOURCE_DIR_YYJSON=/path/to/yyjson` with full source trees.

```sh
cmake -S . -B build-http -DCMAKE_BUILD_TYPE=Release -DGHASSAN_HTTP=ON
cmake --build build-http --parallel 2
ctest --test-dir build-http -R http_frontend --output-on-failure
./build-http/ghassan-http config/site.json
```

From a second terminal in the checkout, try these requests.

```sh
curl --fail -H 'Host: ghassanstore.ma' http://127.0.0.1:7070/
curl --fail -H 'Host: ghassanstore.ma' http://127.0.0.1:7070/healthz
```

The hostname is matched locally. A public domain is unnecessary for this
test. To exercise the proxy, run both tunnel processes and a test origin on
9000 with an /api/ route. Then send a request to 7070 with the same Host.
The CTest integration test does this automatically using random local ports.

## Request handling

| Path | Behavior |
| --- | --- |
| / | GET or HEAD serves one preloaded HTML page up to 2 MiB |
| /healthz | GET or HEAD serves process liveness. It does not probe the origin |
| /api/… | GET, POST, PUT, PATCH and DELETE use a persistent HTTP/1.1 client to the fixed local origin_port |
| Other paths | Closed with a 404 |

The site JSON contains exactly five fields. The listener and upstream ports
must be distinct. Use a lowercase bare hostname, an index_file relative to the
working directory or an absolute path, and 1 to 1024 max_clients. Configuration
and HTML are loaded at startup. Restart to pick up changes. simdjson parses
configuration. yyjson serializes the liveness response once. API bodies stay
opaque and are never parsed as JSON.

The single Asio event loop uses Boost.Beast for HTTP framing. It retains at
most one upstream connection per downstream client. Each request has a 10 s
read deadline and origin I/O has a 5 s budget. An upstream failure produces
502 without automatically replaying a write. The maximum client count bounds
admission. Excess connections are closed. Tune this limit to the tunnel slots
and memory budget. Idle persistent upstream connections still occupy slots.

## Interoperability limits

- This is an HTTP/1.1 subset for small bearer-token APIs. The Host must match
  the configured name without a port. Request and response headers are capped
  at 8 KiB and bodies at 256 KiB. Bodies are buffered, so budget additional
  memory outside the relay pool. Request transfer coding, Expect, Upgrade,
  compressed requests and percent-encoded paths are rejected.
- The client forwards Authorization, Content-Type, Accept, Accept-Language,
  User-Agent, If-None-Match, Idempotency-Key, X-App-Version and X-Platform.
  Response headers are restricted to Content-Type, Content-Encoding, ETag,
  WWW-Authenticate and Retry-After plus locally generated framing and cache
  policy. Cookies and redirects are unsupported. Authentication remains the
  responsibility of the application.
- Use the original raw TCP listener for large uploads, streaming and
  WebSocket. Its integration test passes an HTTP upgrade, a server greeting
  and a masked binary frame unchanged. It enforces no HTTP access policies.
- The outbound client only connects to a fixed loopback port. It is not a
  general HTTPS client for external services. There is no FCM, HTTP/2,
  HTTP/3 or QUIC implementation in the optional frontend.
