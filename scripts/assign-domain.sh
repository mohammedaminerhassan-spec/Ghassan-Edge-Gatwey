#!/bin/sh
# Reserve a hostname and loopback port locally. Does not change public DNS.
set -eu
exec python3 - "$@" <<'PY'
import fcntl
import ipaddress
import os
import re
import secrets
import sys
from pathlib import Path

def fail(message):
    raise SystemExit(message)

if not 4 <= len(sys.argv) <= 5:
    fail('usage: assign-domain.sh LABEL IPV4 INGRESS_PORT [REGISTRY]')
label, address, port = sys.argv[1:4]
zone = os.environ.get('GHC_ZONE', 'ghassanteam.ma').lower()
pattern = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if len(zone) > 189 or len(zone.split('.')) < 2 or not all(re.fullmatch(pattern, x) for x in zone.split('.')):
    fail('invalid DNS zone')
if label and not re.fullmatch(pattern, label):
    fail('invalid DNS label (lowercase ASCII, digits and hyphens)')
try:
    address = str(ipaddress.IPv4Address(address))
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError()
    port = str(int(port))
except ValueError:
    fail('invalid IPv4 or port')
registry = Path(sys.argv[4] if len(sys.argv) == 5 else 'domains.tsv')
# Administrator-owned registry directory. Lock the complete read/check/write.
fd = os.open(registry, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'r+') as file:
    fcntl.flock(file, fcntl.LOCK_EX)
    rows = [line.rstrip('\n').split('\t') for line in file if line.strip()]
    if any(len(row) != 4 for row in rows):
        fail('invalid registry row; repair before allocating')
    used = {row[1] for row in rows}
    if any(row[3] == port for row in rows):
        fail('ingress port already reserved')
    if not label:
        while True:
            label = 't' + secrets.token_hex(8)
            if f'{label}.{zone}' not in used:
                break
    domain = f'{label}.{zone}'
    if domain in used:
        fail('domain already reserved')
    file.seek(0, os.SEEK_END)
    file.write(f'{label}\t{domain}\t{address}\t{port}\n')
    file.flush()
    os.fsync(file.fileno())

print(f'''# Reserved locally: {domain}; DNS and TLS must still be configured.
# Agent settings:
public_domain: {domain}
tunnel_ip: {domain}
fallback_ip: {address}
expected_ip: {address}
status_seconds: 5

# nginx HTTP context (declare map once per server, not per tenant):
# map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
server {{
    listen 443 ssl;
    server_name {domain};
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    location / {{
        proxy_pass http://127.0.0.1:{port};
        proxy_set_header Host {domain};
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }}
}}''')
PY
