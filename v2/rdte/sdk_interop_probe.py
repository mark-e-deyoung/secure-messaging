"""Synthetic shared-service SDK oracle. No real credentials, payloads or endpoints.

Run only in an isolated fixture environment with port 8765 free. Native SDKs
must emit a complete HTTP status line and body; rejection is not delivery.
"""
import argparse
import concurrent.futures
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

URL = 'http://127.0.0.1:8765'
LIMIT = 16 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def strict_json(raw):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError('duplicate response key')
            result[k] = v
        return result
    def no_constant(_):
        raise ValueError('nonfinite response number')
    return json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=unique,
                      parse_constant=no_constant)


def http(path, raw=None, headers=None):
    req = urllib.request.Request(URL + path, data=raw, headers=headers or {},
                                 method='POST' if raw is not None else 'GET')
    try:
        response = OPENER.open(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read(LIMIT + 1)
        assert len(body) <= LIMIT
        return response.status, body


def command(op, action, version, audience='human'):
    return json.dumps({'audience': audience, 'command': {
        'id': 'synthetic-demo', 'op_id': op, 'action': action, 'expected': version}},
        separators=(',', ':')).encode('ascii')


def state():
    status, body = http('/state')
    assert status == 200
    return strict_json(body)


def sdk(client, raw, refuse_locally=False):
    if client == ['python-http']:
        assert not refuse_locally
        return http('/apply', raw, {'Content-Type': 'application/json'})
    p = subprocess.run(client, input=raw, capture_output=True, timeout=15, check=False)
    if refuse_locally:
        assert p.returncode != 0 and not p.stdout, (client, p.returncode, p.stdout[:80])
        if client[0] == 'dotnet':
            assert p.returncode == 2 and p.stderr == b'fixture_refused\n', 'uncontrolled .NET refusal'
        return None, b''
    assert p.returncode == 0, (client, p.returncode, p.stderr[:200])
    prefix, newline, body = p.stdout.partition(b'\n')
    assert newline and len(body) <= LIMIT and prefix in {b'200', b'400', b'403', b'409'}, prefix
    return int(prefix), body


def check_record(record, status, version):
    assert record == {'id': 'synthetic-demo', 'state': status, 'version': version,
                      'sender': 'demo-sender', 'recipient': 'demo-recipient'}, record
    assert type(record['version']) is int


def suite(clients):
    native = clients[0]
    all_clients = clients + [['python-http']]
    count = 0
    initial = command('fixture-0', 'submit', 0)
    # Concurrent same operation across distinct client processes/audiences.
    jobs = [(all_clients[i % len(all_clients)], command('fixture-0', 'submit', 0, a))
            for i, a in enumerate(('human', 'automation', 'actor', 'human', 'actor', 'automation'))]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        receipts = list(pool.map(lambda job: sdk(*job), jobs))
    first = strict_json(receipts[0][1])
    for code, raw in receipts:
        assert code == 200 and strict_json(raw) == first
        check_record(strict_json(raw), 'accepted', 1)
        count += 1
    check_record(state(), 'accepted', 1)
    conflict = sdk(native, command('fixture-0', 'submit', 1))
    assert conflict[0] == 409 and strict_json(conflict[1]) == {'error': 'idempotency_conflict'}
    count += 1
    before = state()
    good = command('probe', 'start', 1)
    invalid = [good.replace(b'"audience":"human"', b'"audience":"human","audience":"actor"'),
               good.replace(b'"audience"', b'"Audience"'),
               good.replace(b'"expected":1', b'"expected":1,"expected":1'),
               good.replace(b'"expected":1', b'"expected":1.0'),
               good.replace(b'"expected":1', b'"expected":9007199254740992'),
               good.replace(b'"expected":1', b'"expected":null'),
               good.replace(b'"start"', b'"unknown"'),
               good.replace(b'"synthetic-demo"', b'"other"'),
               good.replace(b'"human"', b'"owner"'), good + b' {}']
    for raw in invalid:
        assert sdk(native, raw)[0] == 400
        assert state() == before
        count += 1
    # The native SDK must refuse over-limit and malformed UTF-8 before output.
    for client in clients:
        for raw in (good + b' ' * (4097 - len(good)), good.replace(b'human', b'hu\xffman')):
            sdk(client, raw, refuse_locally=True)
            assert state() == before
            count += 1
        padded = initial + b' ' * (4096 - len(initial))
        code, raw = sdk(client, padded)
        assert code == 200 and strict_json(raw) == first and state() == before
        count += 1
    for headers in ({'Host': 'example.invalid'}, {'Origin': 'http://example.invalid'}):
        assert http('/apply', good, headers)[0] == 403 and state() == before
        count += 1
    # Distinct competing transitions: exactly one version winner.
    starts = [(native, command('fixture-1a', 'start', 1, 'automation')),
              (['python-http'], command('fixture-1b', 'start', 1, 'actor'))]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda job: sdk(*job), starts))
    assert sorted(code for code, _ in outcomes) == [200, 409]
    for code, raw in outcomes:
        if code == 200:
            check_record(strict_json(raw), 'sending', 2)
        else:
            assert strict_json(raw) == {'error': 'version_conflict'}
        count += 1
    check_record(state(), 'sending', 2)
    for version, (action, target) in enumerate((('defer', 'retry_deferred'), ('start', 'sending'),
                    ('sent', 'transport_accepted'), ('ack', 'recipient_acknowledged'),
                    ('complete', 'completed')), start=2):
        raw = command(f'fixture-{version}', action, version, 'actor' if version % 2 else 'automation')
        client = all_clients[version % len(all_clients)]
        code, body = sdk(client, raw)
        assert code == 200
        record = strict_json(body)
        check_record(record, target, version + 1)
        code, body = sdk(all_clients[(version + 1) % len(all_clients)], raw)
        assert code == 200 and strict_json(body) == record
        check_record(state(), target, version + 1)
        count += 2
    for client in all_clients:
        code, body = sdk(client, initial)
        assert code == 200 and strict_json(body) == first
        check_record(state(), 'completed', 7)
        count += 1
    return {'controls': count, 'sdk_count': len(clients), 'final_version': 7,
            'state': 'completed', 'scope': 'synthetic in-memory shared service'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('demo', type=Path)
    parser.add_argument('--java-classes', type=Path)
    parser.add_argument('--dotnet-dll', type=Path)
    args = parser.parse_args()
    clients = []
    if args.java_classes:
        clients.append(['java', '-cp', str(args.java_classes.resolve()), 'FixtureClient'])
    if args.dotnet_dll:
        clients.append(['dotnet', str(args.dotnet_dll.resolve())])
    if not clients:
        parser.error('at least one native SDK is required')
    with socket.socket() as test:
        test.bind(('127.0.0.1', 8765))
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([str(args.demo.resolve()), '-mode', 'serve'], stdout=log, stderr=log)
        try:
            for _ in range(50):
                assert process.poll() is None, 'fixture exited'
                try:
                    assert state()['version'] == 0
                    break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError('fixture startup timeout')
            print(json.dumps(suite(clients), sort_keys=True))
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


if __name__ == '__main__':
    main()
