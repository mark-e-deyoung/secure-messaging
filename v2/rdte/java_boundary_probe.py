"""Synthetic loopback-only SDK qualification; no real endpoints or credentials."""
import argparse
import concurrent.futures
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
import time

LIMIT = 16 * 1024
NORMAL = 'fictional Übergabe ส่งมอบ'.encode('utf-8')
LOCK = threading.Lock()
HITS = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        with LOCK:
            HITS.append(('redirect-target', b''))
        self.send_error(500)

    def do_POST(self):
        if self.path != '/apply':
            self.send_error(404)
            return
        raw = self.rfile.read(int(self.headers['Content-Length']))
        with LOCK:
            HITS.append(('apply', raw))
        try:
            if raw == b'chunked-over':
                self.send_response(200)
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                for block in (b'a' * 8192, b'b' * 8192, b'c'):
                    self.wfile.write(f'{len(block):x}\r\n'.encode() + block + b'\r\n')
                    self.wfile.flush()
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
                return
            if raw == b'stall':
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'x')
                self.wfile.flush()
                time.sleep(20)
                self.close_connection = True
                return
            code = 302 if raw == b'redirect' else 200
            body = {b'limit': b'x' * LIMIT, b'fixed-over': b'x' * (LIMIT + 1),
                    b'bad-utf8': b'x\xffy', b'truncated': b'partial',
                    b'redirect': b'not-followed'}.get(raw, NORMAL)
            self.send_response(code)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            if code == 302:
                self.send_header('Location', '/redirect-target')
            self.send_header('Content-Length', str(len(body) + (5 if raw == b'truncated' else 0)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            if raw == b'truncated':
                self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            pass


def run_one(client, case, raw):
    start = time.monotonic()
    try:
        p = subprocess.run(client, input=raw,
                           capture_output=True, timeout=14, check=False)
        return {'case': case, 'exit': p.returncode, 'elapsed': time.monotonic() - start,
                'stdout': p.stdout, 'stderr': p.stderr, 'timeout': False}
    except subprocess.TimeoutExpired as e:
        return {'case': case, 'exit': None, 'elapsed': time.monotonic() - start,
                'stdout': e.stdout or b'', 'stderr': e.stderr or b'', 'timeout': True}


def suite(client, candidate):
    cases = [('normal', b'normal'), ('limit', b'limit'), ('fixed-over', b'fixed-over'),
             ('chunked-over', b'chunked-over'), ('bad-utf8', b'bad-utf8'),
             ('truncated', b'truncated'), ('redirect', b'redirect'),
             ('bad-request', b'bad\xffrequest'), ('request-limit', b'a' * 4096),
             ('request-over', b'b' * 4097)]
    if candidate:
        cases.insert(0, ('stall', b'stall'))
    with LOCK:
        HITS.clear()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda c: run_one(client, *c), cases))
    with LOCK:
        hits = list(HITS)
    observed = {r['case']: r for r in rows}
    expected_ok = {'normal': b'200\n' + NORMAL, 'limit': b'200\n' + b'x' * LIMIT,
                   'redirect': b'302\nnot-followed', 'request-limit': b'200\n' + NORMAL}
    for case, body in expected_ok.items():
        r = observed[case]
        assert r['exit'] == 0 and r['stdout'] == body, (case, r['exit'], len(r['stdout']))
    for case in ('truncated', 'request-over'):
        r = observed[case]
        assert r['exit'] is not None and r['exit'] != 0 and not r['stdout'], case
    assert ('apply', b'b' * 4097) not in hits
    assert not any(kind == 'redirect-target' for kind, _ in hits)
    if candidate:
        for case in ('fixed-over', 'chunked-over', 'bad-utf8', 'bad-request', 'stall'):
            r = observed[case]
            assert r['exit'] is not None and r['exit'] != 0 and not r['stdout'], (case, r)
        assert ('apply', b'bad\xffrequest') not in hits
        assert observed['stall']['elapsed'] < 13.5
        if client[0] == 'dotnet':
            for case in ('fixed-over', 'chunked-over', 'bad-utf8', 'bad-request',
                         'stall', 'truncated', 'request-over'):
                r = observed[case]
                assert r['exit'] == 2 and r['stderr'] == b'fixture_refused\n', case
    else:
        assert ('apply', b'bad\xffrequest') in hits
        assert observed['fixed-over']['stdout'] == b'200\n' + b'x' * (LIMIT + 1)
        assert observed['chunked-over']['stdout'] == b'200\n' + b'a' * 8192 + b'b' * 8192 + b'c'
        assert observed['bad-utf8']['exit'] == 0 and b'\xef\xbf\xbd' in observed['bad-utf8']['stdout']
    return [{k: (len(v) if k in ('stdout', 'stderr') else round(v, 3) if k == 'elapsed' else v)
             for k, v in r.items()} for r in rows]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('classes', type=Path, nargs='?')
    cli.add_argument('--dotnet-dll', type=Path)
    cli.add_argument('--baseline', action='store_true')
    args = cli.parse_args()
    if (args.classes is None) == (args.dotnet_dll is None):
        cli.error('specify Java classes or --dotnet-dll, not both')
    if args.baseline and args.dotnet_dll:
        cli.error('baseline oracle is specific to the original Java client')
    client = (['java', '-cp', str(args.classes.resolve()), 'FixtureClient']
              if args.classes else ['dotnet', str(args.dotnet_dll.resolve())])
    server = ThreadingHTTPServer(('127.0.0.1', 8765), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = suite(client, not args.baseline)
        print(json.dumps({'profile': 'baseline' if args.baseline else 'candidate',
                          'cases': result}, ensure_ascii=False))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


if __name__ == '__main__':
    main()
