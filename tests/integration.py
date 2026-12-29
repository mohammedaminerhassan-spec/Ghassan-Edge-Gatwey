"""Exercise the compiled processes with disposable TLS identities and an HTTP origin."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from contextlib import ExitStack
from tempfile import TemporaryDirectory
from threading import Thread
import http.client
import os
import socket
import ssl
import subprocess
import sys
import time

root = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1]).resolve()


def issue():
    def run(*args):
        subprocess.run(['openssl', *args], check=True, stderr=subprocess.DEVNULL)
    run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-days', '1', '-subj', '/CN=Test', '-keyout', 'ca.key', '-out', 'ca.crt')
    for name in ['edge', 'agent', 'wrong']:
        Path('ext').write_text(f'subjectAltName=DNS:{name}.test\nbasicConstraints=CA:FALSE\n')
        run('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-subj', f'/CN={name}', '-keyout', name+'.key', '-out', 'req')
        run('x509', '-req', '-in', 'req', '-CA', 'ca.crt', '-CAkey', 'ca.key',
            '-CAcreateserial', '-days', '1', '-extfile', 'ext', '-out', name+'.crt')


class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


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
        Path(role+'.yaml').write_text(cfg)
    for invalid in [cfg+'workers: 6', cfg+'unknown: x', cfg.replace('streams_per_worker: 32', 'streams_per_worker: 0')]:
        Path('bad.yaml').write_text(invalid + '\n')
        assert subprocess.run([exe, 'bad.yaml'], timeout=2).returncode == 1
    print('PASS config validation')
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
    finally:
        for process in (agent, edge):
            if process:
                process.kill()
                process.wait()
