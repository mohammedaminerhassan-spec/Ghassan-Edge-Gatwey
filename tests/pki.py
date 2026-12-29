from pathlib import Path
import subprocess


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
