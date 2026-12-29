"""End-to-end HTTP frontend -> edge -> mTLS -> agent -> local origin."""
from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pki import issue

root = Path(__file__).resolve().parents[1]
http_bin, tunnel_bin = map(lambda p: Path(p).resolve(), sys.argv[1:])
requests = []


class Echo(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        requests.append((self.client_address, self.path, self.headers))
        data = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Internal', 'hidden')
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=7)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def connect(port):
    return http.client.HTTPConnection('127.0.0.1', port, timeout=7)


def start(stack, *cmd):
    process = subprocess.Popen(cmd)
    stack.callback(stop, process)
    return process


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Echo) as origin, ExitStack() as pool:
    os.chdir(tmp)
    issue()
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with ExitStack() as reserve:
        sockets = [reserve.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        front, ingress, tunnel = (s.getsockname()[1] for s in sockets)
    for role in ('edge', 'agent'):
        cfg = (root / 'config' / (role+'.yaml')).read_text()
        local = ingress if role == 'edge' else origin.server_port
        cfg = cfg.replace('tunnel_port: 9443', f'tunnel_port: {tunnel}')
        cfg = cfg.replace('local_port: 8080', f'local_port: {local}').replace('local_port: 9000', f'local_port: {local}')
        Path(role+'.yaml').write_text(cfg)
        start(pool, tunnel_bin, role+'.yaml')
    config = json.loads((root / 'config/site.json').read_text())
    page = root / config['index_file']
    config.update(listen_port=front, origin_port=ingress, index_file=str(page))
    path = Path('site.json')
    for invalid in [dict(config, origin_port=front), dict(config, max_clients=0), dict(config, unknown=1)]:
        path.write_text(json.dumps(invalid))
        assert subprocess.run([http_bin, path], timeout=3).returncode == 1
    path.write_text(json.dumps(config))
    server = start(pool, http_bin, path)
    client = connect(front)
    for _ in range(150):
        assert server.poll() is None
        try:
            client.connect()
            break
        except ConnectionRefusedError:
            time.sleep(.02)
    headers = {'Host': 'ghassanstore.ma', 'X-Forwarded-For': 'internal', 'Authorization': 'Bearer demo'}
    for method, target, expected in [('GET', '/', page.read_bytes()), ('HEAD', '/', b''), ('GET', '/healthz', None)]:
        client.request(method, target, headers=headers)
        reply = client.getresponse()
        assert reply.status == 200
        body = reply.read()
        if expected is None:
            assert json.loads(body) == {'host': 'ghassanstore.ma', 'status': 'up'}
        else:
            assert body == expected
    assert not requests
    for n in (1, 75000, 256*1024):
        data = os.urandom(n)
        client.request('POST', '/api/test?q=ok', data, headers=headers)
        reply = client.getresponse()
        assert reply.status == 200 and reply.read() == data and not reply.getheader('X-Internal')
    assert len(requests) == 3 and len({r[0] for r in requests}) == 1
    for _, target, fields in requests:
        assert target == '/api/test?q=ok'
        assert fields['Authorization'] == 'Bearer demo' and 'X-Forwarded-For' not in fields
    client.close()
    for host, target, size, status in [('wrong', '/', 0, 400), ('ghassanstore.ma', '/api/../x', 0, 404),
                                       ('ghassanstore.ma', '/api/body', 300000, 413)]:
        c = connect(front)
        c.request('POST', target, headers={'Host': host, 'Content-Length': str(size)})
        reply = c.getresponse()
        assert reply.status == status, reply.status
        c.close()
    assert len(requests) == 3
    print('PASS static GET/HEAD, health JSON, bounded API proxy, connection reuse and routing limits')
