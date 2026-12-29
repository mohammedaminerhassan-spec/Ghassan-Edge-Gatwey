"""Mux integration: pooled mTLS tunnels carrying many concurrent TCP streams."""
import http.client
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from pki import issue

root = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1]).resolve()


class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '5')
        self.end_headers()
        self.wfile.write(b'hello')

    def log_message(self, *args):
        pass


def exchange(size):
    body = os.urandom(size)
    client = http.client.HTTPConnection('127.0.0.1', ingress, timeout=10)
    try:
        client.request('POST', '/echo', body)
        response = client.getresponse()
        assert response.status == 200 and response.read() == body
    finally:
        client.close()


with TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin:
    os.chdir(tmp)
    issue()
    Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(('127.0.0.1', 0))
        tunnel, ingress = a.getsockname()[1], b.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u1, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u2:
        for sock in (u1, u2):
            sock.bind(('127.0.0.1', 0))
        udp_edge, udp_origin = u1.getsockname()[1], u2.getsockname()[1]
    udp_stop = Event()
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(('127.0.0.1', udp_origin))
    udp_sock.settimeout(.2)

    def udp_echo():
        while not udp_stop.is_set():
            try:
                data, addr = udp_sock.recvfrom(65536)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            udp_sock.sendto(data, addr)

    Thread(target=udp_echo, daemon=True).start()
    for role in ['mux-edge', 'mux-agent']:
        cfg = (root / 'config' / (role + '.yaml')).read_text()
        cfg = cfg.replace('9443', str(tunnel)).replace('8080', str(ingress)).replace('9000', str(origin.server_port))
        cfg += f"udp_port: {udp_edge if role == 'mux-edge' else udp_origin}\n"
        Path(role + '.yaml').write_text(cfg)
    check = subprocess.run([exe, '--check', 'mux-agent.yaml'], capture_output=True, text=True)
    assert check.returncode == 0 and 'Configuration and TLS credentials valid' in check.stdout, check.stderr
    edge = subprocess.Popen([exe, 'mux-edge.yaml'], stderr=subprocess.PIPE, text=True)
    agent = None
    try:
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', tunnel), timeout=.2).close()
                break
            except OSError:
                time.sleep(.02)
        else:
            raise RuntimeError('mux edge failed to start: ' + edge.stderr.readline())
        # The edge must reject a CA-signed but unauthorized identity.
        def tls_client(name):
            ctx = ssl.create_default_context(cafile='ca.crt')
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(name + '.crt', name + '.key')
            return ctx.wrap_socket(socket.create_connection(('127.0.0.1', tunnel), timeout=3),
                                   server_hostname='edge.test')
        try:
            with tls_client('wrong') as bad:
                bad.sendall(struct.pack('!IBII', 0, 5, 0, 0))
                assert not bad.recv(1)
        except (ssl.SSLError, ConnectionError):
            pass
        print('PASS mux unauthorized identity rejected')
        # Even authenticated peers cannot advertise unbounded frame sizes.
        with tls_client('agent') as malformed:
            malformed.sendall(struct.pack('!IBII', 1, 2, 64 * 1024 * 1024, 0))
            try:
                assert not malformed.recv(1)
            except (ssl.SSLError, ConnectionError):
                pass
        print('PASS mux oversized frame rejected')
        agent = subprocess.Popen([exe, 'mux-agent.yaml'], stderr=subprocess.PIPE, text=True)
        # Poll until the pool handshake completes instead of a fixed sleep:
        # CI runners (especially under ASan) vary widely in startup latency.
        deadline = time.monotonic() + 20
        while True:
            try:
                exchange(8192)
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.2)
        # 64 concurrent streams over the pooled tunnels (pool file descriptor
        # cost stays at warm_tunnels, unlike one TLS connection per stream)
        with ThreadPoolExecutor(16) as pool:
            list(pool.map(exchange, [0, 1024, 65536, 2**20, 8192] * 13))
        print('PASS mux 65 concurrent exchanges over pooled TLS')
        # half-close: server reply must survive client SHUT_WR
        with socket.create_connection(('127.0.0.1', ingress), timeout=10) as stream:
            stream.sendall(b'POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ntest')
            stream.shutdown(socket.SHUT_WR)
            reply = bytearray()
            while part := stream.recv(4096):
                reply.extend(part)
            assert reply.endswith(b'\r\n\r\ntest'), reply[:100]
        print('PASS mux half-close')
        def udp_roundtrip(client, payload):
            deadline = time.monotonic() + 20
            while True:
                client.settimeout(2)
                client.sendto(payload, ('127.0.0.1', udp_edge))
                try:
                    data, _ = client.recvfrom(65536)
                except (socket.timeout, TimeoutError):
                    data = None
                if data == payload:
                    return
                if time.monotonic() > deadline:
                    raise AssertionError(f'UDP roundtrip failed for {payload!r}: got {data!r}')

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            udp_roundtrip(client, b'udp-ping-123')
            # Reuse the very same UDP endpoint following an agent outage.
            agent.terminate()
            agent.wait(timeout=8)
            assert agent.returncode == 0, agent.stderr.read()
            agent = subprocess.Popen([exe, 'mux-agent.yaml'], stderr=subprocess.PIPE, text=True)
            udp_roundtrip(client, b'udp-after-reconnect')
        exchange(65536)
        print('PASS mux UDP datagram roundtrip and reconnect')
        agent.send_signal(signal.SIGUSR1)
        time.sleep(.2)
    finally:
        udp_stop.set()
        udp_sock.close()
        for process in (agent, edge):
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if process:
                assert process.returncode == 0, process.stderr.read()
print('PASS ghassan-mux integration')
