# Ghassan Edge Gateway

A Linux C++23 reverse tunnel for GhassanStore. This first milestone forwards a
single fixed TCP service over mutually authenticated TLS 1.3. Keep it on a
trusted test network. Public hosting and HTTP policy are future milestones.

## Run the integration suite

Install GCC 14 or a compatible C++23 compiler, Make, OpenSSL 3 development
headers, the openssl CLI and Python 3.10+. The runtime only needs the C++
runtime, Linux and OpenSSL. Run from the repository root.

```sh
make test
```

The suite generates temporary keys, starts an HTTP echo origin, runs both
roles on random loopback ports and checks authorization, concurrent transfers,
persistent HTTP connections and recovery after restarting the edge.
Handshake errors during the negative tests are expected.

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

See [operations](docs/operations.md) for limits, configuration and next steps.
