"""Exercise the compiled processes with disposable TLS identities and an HTTP origin."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
        Path(role+'.yaml').write_text(cfg)
    for invalid in ['workers: 6', 'unknown: x']:
        Path('bad.yaml').write_text(cfg + invalid + '\n')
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
