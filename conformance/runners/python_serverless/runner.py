# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The conformance runner of the Python function library
(``tom-secrets-serverless``, import ``tsm_serverless``, protocol.md 6.30).

Reads one case of the gateway table per line on standard input,
``{"case": name, "runtimeDir": dir, "action": {...}, "gateway": {...}}``,
runs its action against the fake gateway and KMS the driver started, and
writes one canonical result line per case on standard output,
``{"case": name, "result": {...}}``. conformance/README.md defines the
actions and the result shapes.

It runs in the virtual environment its runner.json makes (the library's
locked ``cryptography``) and imports the library from the repository.
"""
import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / 'clients' / 'python'
                       / 'serverless' / 'src'))

import tsm_serverless as ts  # noqa: E402


def failure(kind, reason=None):
    error = {'kind': kind}
    if reason:
        error['reason'] = reason
    return {'error': error}


def error_result(e):
    if isinstance(e, ts.ServerlessError):
        return failure(e.kind, e.reason)
    return failure('internal')


def value(v):
    return {'text': v.text, 'version': v.version}


def gateway(action, g):
    """The calls in order on one client, with a Kubernetes proof whose token
    carries the session's binding."""
    window = (action.get('client') or {}).get('retryWindowMs')
    client = ts.GatewayClient(
        g['url'], g['group'], ts.parse_approver_keys(json.dumps(g['approvers'])),
        lambda binding: {'kind': 'kubernetes', 'jwt': f'demo.{binding}'},
        retry_window=window / 1000
        if isinstance(window, int) and not isinstance(window, bool)
        else ts.DEFAULT_RETRY_WINDOW)
    results = []
    try:
        for call in action['calls']:
            refresh = bool(call.get('refresh'))
            try:
                if 'get' in call:
                    results.append(value(client.get(call['get'], field=call.get('field'),
                                                    refresh=refresh)))
                else:
                    refs = [(r['ref'], r.get('field')) for r in call['getMany']]
                    answers = client.get_many(refs, refresh=refresh)
                    results.append({'values': [error_result(a) if isinstance(a, Exception)
                                               else value(a) for a in answers]})
            except ts.ServerlessError as e:
                results.append(error_result(e))
    finally:
        client.close()
    return {'results': results}


def bundle(action, g, runtime_dir):
    """The bundle in the runtime directory, its data key unwrapped at the fake
    KMS with the function's environment."""
    unwrapper = ts.KmsUnwrapper(env=ts.environment_of(g['environment']),
                                aws_endpoint=g['kms']['aws'], gcp_endpoint=g['kms']['gcp'],
                                azure_endpoint=g['kms']['azure'])
    try:
        b = ts.Bundle.open_file(os.path.join(runtime_dir, action['file']), unwrapper=unwrapper)
        return {'subject': b.subject, 'values': [value(b.value(r)) for r in action['refs']]}
    except ts.ServerlessError as e:
        return error_result(e)


def main():
    # The driver speaks UTF-8, whatever the console's code page is.
    sys.stdin.reconfigure(encoding='utf-8')
    sys.stdout.reconfigure(encoding='utf-8')
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        action = request['action']
        if action['do'] == 'gateway':
            result = gateway(action, request['gateway'])
        elif action['do'] == 'bundle':
            result = bundle(action, request['gateway'], request['runtimeDir'])
        else:
            result = failure('unsupported')
        sys.stdout.write(json.dumps({'case': request['case'], 'result': result},
                                    sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=False) + '\n')
        sys.stdout.flush()


if __name__ == '__main__':
    main()
