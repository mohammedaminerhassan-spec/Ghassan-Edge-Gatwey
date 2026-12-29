"""Paired loopback trials against local binaries. No remote target option."""
import argparse
from contextlib import ExitStack
import csv
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'tests'))
from pki import issue


def metrics(processes):
    ticks = rss = 0
    for proc in processes:
        path = Path('/proc') / str(proc.pid)
        fields = (path / 'stat').read_text().split(') ')[1].split()
        ticks += int(fields[11]) + int(fields[12])
        rss += int((path / 'statm').read_text().split()[1])
    return ticks / os.sysconf('SC_CLK_TCK'), rss * os.sysconf('SC_PAGESIZE') // 1024


def terminate(p):
    p.kill()
    p.wait()


def bind_to(index, width):
    if not args.isolate:
        return None
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < index + width:
        raise RuntimeError('not enough CPUs for --isolate')
    return lambda: os.sched_setaffinity(0, cpus[index:index+width])


def trial(binary, clients, rounds, workers, options):
    with ExitStack() as stack:
        sockets = [socket.socket() for _ in range(3)]
        for s in sockets:
            s.bind(('127.0.0.1', 0))
        tunnel, ingress, origin = [s.getsockname()[1] for s in sockets]
        for s in sockets:
            s.close()
        processes = []
        for role in ('edge', 'agent'):
            template = (root / 'config' / (role + '.yaml')).read_text()
            cfg = dict(line.split(': ', 1) for line in template.splitlines()
                       if line and not line.startswith('#'))
            cfg.update(tunnel_port=tunnel, local_port=ingress if role == 'edge' else origin,
                       workers=workers, streams_per_worker=max(32, clients))
            cfg.update(options)
            path = Path(role + '.yaml')
            path.write_text(''.join(f'{k}: {v}\n' for k, v in cfg.items()))
            proc = subprocess.Popen([binary, path], preexec_fn=bind_to(len(processes)*workers, workers))
            stack.callback(terminate, proc)
            processes.append(proc)
            if role == 'edge':
                for _ in range(200):
                    if proc.poll() is not None:
                        raise RuntimeError('edge failed to start')
                    try:
                        socket.create_connection(('127.0.0.1', tunnel), .1).close()
                        break
                    except OSError:
                        time.sleep(.01)
        driver = subprocess.Popen([args.driver, str(origin), str(ingress), str(clients), str(rounds)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  preexec_fn=bind_to(2*workers, 2))
        stack.callback(terminate, driver)
        if driver.stdout.readline().strip() != 'ready':
            raise RuntimeError('warmup failed')
        before, _ = metrics(processes)
        driver.stdin.write('g')
        driver.stdin.flush()
        seconds = float(driver.stdout.readline())
        after, rss = metrics(processes)
        percentiles = driver.stdout.readline().split()
        if driver.wait(timeout=10) or len(percentiles) != 3:
            raise RuntimeError('invalid run')
        count = clients * rounds
        return [binary.name, workers, clients, count, round(count / seconds), *percentiles,
                round((after - before) * 1e6 / count, 2), rss]


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binaries', type=Path, nargs='+')
parser.add_argument('--driver', type=Path, default=root / 'build/traffic')
parser.add_argument('--isolate', action='store_true', help='assign disjoint CPU sets to edge, agent and driver')
parser.add_argument('--workers', type=int, default=1)
parser.add_argument('--clients', type=int, nargs='+', default=[1, 16])
parser.add_argument('--requests', type=int, default=20000, help='total per trial, rounded down')
parser.add_argument('--repeat', type=int, default=3)
parser.add_argument('--set', action='append', default=[], choices=['pin_workers: true', 'tcp_nodelay: false',
                                                                  'buffer_bytes: 4096'])
args = parser.parse_args()
args.driver = args.driver.resolve()
bins = [p.resolve() for p in args.binaries]
output = csv.writer(sys.stdout, lineterminator='\n')
output.writerow('binary workers clients requests rps p50_us p95_us p99_us cpu_us_per_req rss_kib'.split())
with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    issue()
    for n in args.clients:
        if not 1 <= n <= 256 or not n <= args.requests <= 5000000:
            parser.error('expected 1..256 clients and clients..5000000 requests')
        for i in range(args.repeat):
            for binary in (bins if i % 2 == 0 else reversed(bins)):
                output.writerow(trial(binary, n, args.requests // n, args.workers,
                                      dict(item.split(': ') for item in args.set)))
                sys.stdout.flush()
