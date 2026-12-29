"""Exercise the compiled processes with disposable TLS identities and an HTTP origin."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from contextlib import ExitStack
from tempfile import TemporaryDirectory
from threading import Thread
import http.client
import base64
import hashlib
import signal
import select
import os
import socket
import ssl
import subprocess
import sys
import time
from pki import issue

root = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1]).resolve()


class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        # A single small, masked WS message exercises transparent upgrade,
        # server-first frames and binary transparency of the TCP tunnel.
        if self.path != '/chat' or self.headers.get('Upgrade') != 'websocket':
            self.send_error(400)
            return
        key = self.headers['Sec-WebSocket-Key']
        self.send_response(101)
        self.send_header('Connection', 'Upgrade')
        self.send_header('Upgrade', 'websocket')
        self.send_header('Sec-WebSocket-Accept', accept_key(key))
        self.end_headers()
        self.wfile.write(b'\x81\x02hi')
        self.close_connection = True
        prefix = self.rfile.read(2)
        if len(prefix) != 2 or prefix[0] != 0x82 or not prefix[1] & 128:
            return
        length = prefix[1] & 127
        if length > 125:
            return
        mask = self.rfile.read(4)
        data = self.rfile.read(length)
        self.wfile.write(bytes([0x82, length]) + masked(data, mask))

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def accept_key(key):
    challenge = (key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()
    return base64.b64encode(hashlib.sha1(challenge).digest()).decode()


def masked(data, mask):
    return bytes(v ^ mask[i % 4] for i, v in enumerate(data))


def chat():
    with socket.create_connection(('127.0.0.1', ingress), timeout=6) as sock:
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall(('GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n'
                      'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
                      f'Sec-WebSocket-Key: {key}\r\n\r\n').encode())
        with sock.makefile('rb') as reader:
            assert reader.readline().startswith(b'HTTP/1.1 101')
            fields = http.client.parse_headers(reader)
            assert fields['Sec-WebSocket-Accept'] == accept_key(key)
            assert reader.read(4) == b'\x81\x02hi'
            payload, mask = os.urandom(125), os.urandom(4)
            sock.sendall(bytes([0x82, 128 | len(payload)]) + mask + masked(payload, mask))
            assert reader.read(127) == b'\x82\x7d' + payload


def exchange(size):
    client = http.client.HTTPConnection('127.0.0.1', ingress, timeout=6)
    try:
        for length in (size, 19):
            body = os.urandom(length)
            client.request('POST', '/echo', body)
            response = client.getresponse()
            assert response.status == 200 and response.read() == body
    finally:
        client.close()


def admission():
    with ExitStack() as stack:
        edge = subprocess.Popen([exe, 'edge.yaml'], stderr=subprocess.PIPE, text=True)
        try:
            wait_edge()
            blocked = [stack.enter_context(socket.create_connection(('127.0.0.1', tunnel), timeout=2))
                       for _ in range(6)]
            for _ in range(6):
                time.sleep(.1)
                edge.send_signal(signal.SIGUSR1)
                assert select.select([edge.stderr], [], [], 2)[0], 'missing worker metrics'
                line = edge.stderr.readline()
                if 'pending_tls=2 ' in line:
                    break
            else:
                raise AssertionError(line)
            for sock in blocked:
                sock.close()
            # Once the stalled peers close, new TLS sessions must be admitted.
            ctx = ssl.create_default_context(cafile='ca.crt')
            ctx.load_cert_chain('agent.crt', 'agent.key')
            with socket.create_connection(('127.0.0.1', tunnel), timeout=4) as raw:
                with ctx.wrap_socket(raw, server_hostname='edge.test') as peer:
                    assert peer.version() == 'TLSv1.3'
            print('PASS pending TLS budget and admission recovery')
        finally:
            edge.terminate()
            edge.wait(timeout=8)
            edge.stderr.close()


def launch(role):
    return subprocess.Popen([exe, role+'.yaml'])


def wait_edge():
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', tunnel), timeout=.2).close()
            return
        except OSError:
            time.sleep(.02)
    raise RuntimeError('edge failed to start')


with TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin:
    os.chdir(tmp)
    issue()
    Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(('127.0.0.1', 0))
        tunnel, ingress = a.getsockname()[1], b.getsockname()[1]
    for role in ['agent', 'edge']:
        cfg = (root / 'config' / (role+'.yaml')).read_text()
        cfg = cfg.replace('9443', str(tunnel)).replace('8080', str(ingress)).replace('9000', str(origin.server_port))
        workers = int(os.environ.get('TEST_WORKERS', '1'))
        cfg = cfg.replace('workers: 4', f'workers: {workers}').replace('idle_seconds: 60', 'idle_seconds: 4')
        if role == 'edge':
            cfg += 'max_handshakes: 2\n'
        if os.getenv('TEST_SMALL'):
            cfg += 'buffer_bytes: 4096\npool_limit_mib: 1\nrelease_tls_buffers: true\n'
        if os.getenv('TEST_TICKETS'):
            cfg += 'tls_tickets: true\n'
        Path(role+'.yaml').write_text(cfg)
        info = subprocess.check_output([exe, '--check', role+'.yaml'], text=True)
        size = 4096 if os.getenv('TEST_SMALL') else 16384
        assert f'pool_bytes={workers * 32 * 2 * size}' in info
    for invalid in [cfg+'workers: 6', cfg+'unknown: x', cfg+'tcp_nodelay: maybe',
                    cfg+'buffer_bytes: 3072', cfg+'warm_tunnels: 33', cfg+'expected_ip: notanip',
                    cfg+'dns_server: notanip',
                    cfg.replace('streams_per_worker: 32', 'streams_per_worker: 256')+'pool_limit_mib: 1', cfg.replace('streams_per_worker: 32', 'streams_per_worker: 0')]:
        Path('bad.yaml').write_text(invalid + '\n')
        assert subprocess.run([exe, 'bad.yaml'], timeout=2).returncode == 1
    print('PASS config validation')
    if workers == 1:
        admission()
    edge = launch('edge')
    agent = None
    try:
        wait_edge()
        for identity in [None, 'wrong']:
            ctx = ssl.create_default_context(cafile='ca.crt')
            if identity:
                ctx.load_cert_chain('wrong.crt', 'wrong.key')
            with socket.create_connection(('127.0.0.1', tunnel), timeout=2) as raw:
                try:
                    with ctx.wrap_socket(raw, server_hostname='edge.test') as sock:
                        assert sock.recv(1) == b''
                except ssl.SSLError:
                    pass
        print('PASS missing and incorrect agent identity rejected')
        agent = launch('agent')
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(exchange, [0, 1024, 65536, 2**20] * 3))
        print('PASS 24 HTTP requests including keepalive and binary data')
        chat()
        print('PASS WebSocket upgrade, server greeting and masked binary frame')
        # Force multiple writes to queue behind a reader with a small window.
        with socket.socket() as reader:
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            reader.settimeout(10)
            reader.connect(('127.0.0.1', ingress))
            data = os.urandom(3 * 1024 * 1024)
            reader.sendall(f'POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: {len(data)}\r\n\r\n'.encode())
            reader.sendall(data)
            time.sleep(.1)
            exchange(4096)
            response = http.client.HTTPResponse(reader)
            response.begin()
            assert response.read() == data
        print('PASS stalled download with concurrent short request')
        with ExitStack() as stack:
            held = []
            for i in range(12):
                client = http.client.HTTPConnection('127.0.0.1', ingress, timeout=6)
                stack.callback(client.close)
                client.request('POST', '/hold', b'hello')
                assert client.getresponse().read() == b'hello'
                held.append((client, client.sock))
            slow = stack.enter_context(socket.create_connection(('127.0.0.1', ingress), timeout=6))
            slow.sendall(b'POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 200\r\n\r\na')
            exchange(32768)
            for client, original in held:
                client.request('POST', '/again', b'ok')
                assert client.getresponse().read() == b'ok' and client.sock is original
            slow.sendall(b'b' * 199)
            assert slow.recv(4096).startswith(b'HTTP/1.1 200')
        print(f'PASS {workers} worker(s) handle 12 persistent clients and a stalled upload')
        with socket.create_connection(('127.0.0.1', ingress), timeout=6) as stream:
            stream.sendall(b'POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ntest')
            stream.shutdown(socket.SHUT_WR)
            reply = bytearray()
            while part := stream.recv(4096):
                reply.extend(part)
            assert reply.endswith(b'\r\n\r\ntest'), reply[:100]
        print('PASS client half-close preserves reply')
        with socket.create_connection(('127.0.0.1', ingress), timeout=8) as stream:
            start = time.monotonic()
            assert stream.recv(1) == b'' and time.monotonic() - start >= 3.5
        print('PASS idle expiration')
        edge.kill()
        edge.wait()
        edge = launch('edge')
        wait_edge()
        exchange(8192)
        print('PASS recovery after edge restart')
        with socket.create_connection(('127.0.0.1', ingress), timeout=6) as stream:
            stream.sendall(b'POST /drain HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello')
            first = http.client.HTTPResponse(stream)
            first.begin()
            assert first.read() == b'hello'
            stream.sendall(b'POST /drain HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhe')
            edge.send_signal(signal.SIGUSR1)
            time.sleep(.3)
            edge.terminate()
            time.sleep(.4)
            stream.sendall(b'llo')
            last = http.client.HTTPResponse(stream)
            last.begin()
            assert last.read() == b'hello'
        assert edge.wait(timeout=8) == 0
        agent.terminate()
        assert agent.wait(timeout=8) == 0
        print('PASS in-flight request drained on SIGTERM')
    finally:
        for process in (agent, edge):
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
