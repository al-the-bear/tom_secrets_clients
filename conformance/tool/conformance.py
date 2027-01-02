#!/usr/bin/env python3
# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The conformance driver of the Tom Secrets Manager's client libraries.

    python3 conformance/tool/conformance.py run [--runner LANG]... [--table T]...
                                               [--case NAME] [--strict]
    python3 conformance/tool/conformance.py gen [--check]
    python3 conformance/tool/conformance.py coverage
    python3 conformance/tool/conformance.py parity [--table T --from RE --to TEXT]
    python3 conformance/tool/conformance.py all     (self-test, gen --check, coverage,
                                                     run --strict)

- `run` builds the fake service and every runner (runners/<lang>/runner.json),
  and for every case of every table starts the fake service with the case's
  script in a fresh runtime directory, hands the case to the runner, and
  compares the runner's result line with the expected one and the frames the
  fake service recorded with the expected frames; every recorded frame is
  validated against the protocol's JSON Schemas. A runner whose toolchain is
  missing is NOT MEASURED, never passed (`--strict` makes that a failure).
- `gen` writes cases/references.json from protocol/vectors/references.json
  and cases/references_realms.json from protocol/vectors/references_realms.json
  (the realm grammar, protocol.md 4.8) (`--check`: fails when they are not
  what gen writes now).
- `coverage` is the enum-coverage gate: every error kind and every message of
  the client endpoint appears in some case.
- `parity` breaks one expectation and one case input and requires every
  runner to go red on each: proof that every runner runs the tables.

A table names the service its cases meet (`"service"`, default `client`):
`client`, the fake secrets service (fake_service/), or `gateway`, the fake
network gateway and KMS of the function libraries (fake_gateway/, protocol.md
6.30). A runner names the services its library speaks (`"services"` in its
runner.json, default `["client"]`) and runs only those tables.

Exit 0 when everything holds. Python 3.9+, with `jsonschema` (4.18+ uses
`referencing`; an older one its `RefResolver`) for the schema validation.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import queue
import re
import shutil
import subprocess
import sys
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL = ROOT.parent / 'protocol'
CASES = ROOT / 'cases'
EXE = '.exe' if os.name == 'nt' else ''
PLATFORM = {'win32': 'windows', 'darwin': 'macos'}.get(sys.platform, 'linux')
FAKE = f'ztmp/bin/fake_service{EXE}'
# `dart build cli` (the gateway links tom_pqc's native code): the bundle's
# executable, with its libraries beside it in lib/.
FAKE_GATEWAY = f'ztmp/bin/fake_gateway/bundle/bin/fake_gateway{EXE}'
# The gateway's throwaway self-signed demo certificate (no secret).
GATEWAY_TLS = '../clients/dart/tom_secrets_provider/test/fixtures/gateway_demo'
GENERATED = 'references.json'
GENERATED_REALMS = 'references_realms.json'

# Client-endpoint messages no library call produces, with why. (match,
# propose and rekeyFile with a file key are library calls, the files table.)
NOT_A_LIBRARY_CALL = {
    'passkeys': 'phase C; only the browser host asks it (5.8)',
    'passkeyCandidates': 'the answer to passkeys',
    'passkeyGet': 'phase C; only the browser host asks it (5.8)',
    'passkeyAssertion': 'the answer to passkeyGet',
    'passkeyCreate': 'phase C; only the browser host asks it (5.8)',
    'passkeyCreated': 'the answer to passkeyCreate',
}


# --------------------------------------------------------------------------
# Case tables
# --------------------------------------------------------------------------

SERVICES = ('client', 'gateway')


def load_tables(names: list[str] | None = None) -> dict[str, list[dict]]:
    return {t: cases for t, (_, cases) in load_services(names).items()}


def load_services(names: list[str] | None = None) -> dict[str, tuple[str, list[dict]]]:
    """{table: (its service, its cases)}."""
    tables = {}
    for path in sorted(CASES.glob('*.json')):
        if names and path.stem not in names and path.name not in names:
            continue
        data = json.loads(path.read_text(encoding='utf-8'))
        service = data.get('service', 'client')
        if service not in SERVICES:
            raise SystemExit(f'{path.name}: unknown service {service!r}')
        tables[path.stem] = (service, data['cases'])
    return tables


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def subset(pattern, actual) -> bool:
    """`pattern` is contained in `actual`: objects by member (`"$absent"`
    requires a member to be missing), lists element by element and of equal
    length, `"$any"` matches anything, and `{"$includes": [...]}` a list
    holding at least those elements (in any order)."""
    if pattern == '$any':
        return True
    if isinstance(pattern, dict) and set(pattern) == {'$includes'}:
        return isinstance(actual, list) and all(
            any(subset(p, a) for a in actual) for p in pattern['$includes'])
    if isinstance(pattern, dict):
        if not isinstance(actual, dict):
            return False
        for key, want in pattern.items():
            if want == '$absent':
                if key in actual:
                    return False
            elif key not in actual or not subset(want, actual[key]):
                return False
        return True
    if isinstance(pattern, list):
        return (isinstance(actual, list) and len(pattern) == len(actual)
                and all(subset(p, a) for p, a in zip(pattern, actual)))
    return pattern == actual


# --------------------------------------------------------------------------
# Schemas
# --------------------------------------------------------------------------

def schema_validator():
    from jsonschema import Draft202012Validator
    schemas = {p.stem: json.loads(p.read_text()) for p in (PROTOCOL / 'schema').glob('*.json')}
    try:
        from referencing import Registry, Resource
        registry = Registry().with_resources(
            (s['$id'], Resource.from_contents(s)) for s in schemas.values())
        options = {'registry': registry}
    except ImportError:
        # jsonschema before 4.18 (e.g. Debian's 4.10) has no `referencing`.
        from jsonschema import RefResolver
        store = {s['$id']: s for s in schemas.values()}
        options = {'resolver_for': lambda schema: RefResolver.from_schema(schema, store=store)}

    def validate(message: dict, path: str | None = None) -> list[str]:
        """[message] against its schema: a frame a client sends, or with
        [path] a request to the network gateway (protocol.md 6.30): at
        `/v1/session` a `gateway.auth`, at `/v1/client` a client-endpoint
        request carried without its frame id."""
        op = message.get('op')
        schema = schemas.get(op)
        if schema is None:
            return [f'no schema for op {op!r}']
        meta = schema['x-tsm']
        problems = []
        if path == '/v1/session':
            if op != 'gateway.auth':
                problems.append(f'{op} is not what a function sends to {path}')
        elif path is not None and path != '/v1/client':
            problems.append(f'a request to {path}, which no gateway serves')
        elif meta['endpoint'] not in ('client', 'any') or meta['direction'] != 'c2s':
            problems.append(f'{op} is not a message a client sends')
        if path == '/v1/client' and 'id' not in message:
            message = {**message, 'id': 1}
        validator = (Draft202012Validator(schema, registry=options['registry'])
                     if 'registry' in options
                     else Draft202012Validator(schema, resolver=options['resolver_for'](schema)))
        problems += [f'{op}{e.json_path[1:]}: {e.message}' for e in validator.iter_errors(message)]
        return problems
    return validate, schemas


# --------------------------------------------------------------------------
# Processes
# --------------------------------------------------------------------------

def venv_python(name: str) -> str:
    """The interpreter of the virtual environment ztmp/venv/<name>, which a
    runner's build makes with `{python} -m venv` (a library with locked
    dependencies, installed there and nowhere else)."""
    venv = ROOT / 'ztmp' / 'venv' / name
    return str(venv / 'Scripts' / 'python.exe' if os.name == 'nt' else venv / 'bin' / 'python')


def command(cmd: list[str]) -> list[str]:
    # {python}: the interpreter running this driver (Python 3.9+, which the
    # suite needs anyway), so a runner never depends on `python3` being on
    # PATH (on Windows it is often missing). {venv:<name>}: the interpreter
    # of the runner's virtual environment. {pathsep}: the separator of a
    # class path (`;` on Windows, else `:`).
    return [re.sub(r'\{venv:(\w+)\}', lambda m: venv_python(m.group(1)),
                   c.replace('{exe}', EXE).replace('{python}', sys.executable)
                   .replace('{pathsep}', os.pathsep)) for c in cmd]


def run_quiet(cmd: list[str]) -> tuple[bool, str]:
    try:
        # A build tool writes in its own code page (MSBuild in the
        # system's language on Windows): read as UTF-8, undecodable bytes
        # replaced, as it only goes to the log.
        done = subprocess.run(command(cmd), cwd=ROOT, capture_output=True, text=True,
                              encoding='utf-8', errors='replace',
                              shell=os.name == 'nt')
    except OSError as e:
        return False, str(e)
    return done.returncode == 0, done.stdout + done.stderr


def spawn(cmd: list[str], env: dict | None = None) -> subprocess.Popen:
    """[cmd] started in the suite's folder with pipes for its standard input
    and output, which speak UTF-8. A byte that does not decode (a message
    in the system's code page on Windows) is replaced: the reading thread
    must never end on it, as the child then blocks on a full pipe."""
    return subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True, encoding='utf-8',
                            errors='replace', env=env)


class Lines:
    """The lines a process writes, read on a thread, with a timeout."""

    def __init__(self, stream):
        self.queue: queue.Queue = queue.Queue()
        threading.Thread(target=self._pump, args=(stream,), daemon=True).start()

    def _pump(self, stream):
        for line in stream:
            self.queue.put(line.rstrip('\r\n'))
        self.queue.put(None)

    def next(self, timeout: float) -> str | None:
        try:
            return self.queue.get(timeout=timeout)
        except queue.Empty:
            return None


@contextlib.contextmanager
def build_lock():
    """Holds `ztmp/build.lock` while the fake service, the fake gateway or a
    runner is built: drivers of several runners run at once, and one must not
    start a binary another is still writing (no lock on Windows, where the
    drivers run one at a time)."""
    (ROOT / 'ztmp').mkdir(parents=True, exist_ok=True)
    with open(ROOT / 'ztmp' / 'build.lock', 'w') as f:
        try:
            import fcntl
        except ImportError:
            yield
            return
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


_BUILT: dict[str, tuple[list[str], set[str], set[str]]] = {}
_FAKE_BUILT = []
_GATEWAY_BUILT = []


def build_gateway():
    """The fake gateway, built once per process with `dart build cli`."""
    if _GATEWAY_BUILT:
        return
    with build_lock():
        _build_gateway()


def _build_gateway():
    for step in (['dart', 'pub', 'get', '--directory', 'fake_gateway'],):
        ok, out = run_quiet(step)
        if not ok:
            raise SystemExit(f'building the fake gateway failed:\n{out}')
    try:
        done = subprocess.run(command(['dart', 'build', 'cli', '-t', 'bin/fake_gateway.dart',
                                       '-o', str(ROOT / 'ztmp' / 'bin' / 'fake_gateway')]),
                              cwd=ROOT / 'fake_gateway', capture_output=True, text=True,
                              encoding='utf-8', errors='replace', shell=os.name == 'nt')
    except OSError as e:
        raise SystemExit(f'building the fake gateway failed: {e}')
    if done.returncode != 0:
        raise SystemExit(f'building the fake gateway failed:\n{done.stdout}{done.stderr}')
    _GATEWAY_BUILT.append(True)


def build(runners: list[str]) -> tuple[dict, list[str]]:
    """Builds the fake service and the runners (once per process); answers
    {lang: (run command, supported actions, services)} and the not-measured
    notes."""
    (ROOT / 'ztmp' / 'bin').mkdir(parents=True, exist_ok=True)
    with build_lock():
        return _build(runners)


def _build(runners: list[str]) -> tuple[dict, list[str]]:
    notes = []
    ok, out = run_quiet(['dart', '--version'])
    if not ok:
        return {}, ['the fake service needs Dart, which is not installed: nothing measured']
    for step in ([] if _FAKE_BUILT else
                 (['dart', 'pub', 'get', '--directory', 'fake_service'],
                  ['dart', 'compile', 'exe', 'fake_service/bin/fake_service.dart', '-o', FAKE])):
        ok, out = run_quiet(step)
        if not ok:
            raise SystemExit(f'building the fake service failed:\n{out}')
    _FAKE_BUILT.append(True)
    commands = {}
    for lang in runners:
        if lang in _BUILT:
            commands[lang] = _BUILT[lang]
            continue
        spec = json.loads((ROOT / 'runners' / lang / 'runner.json').read_text())
        ok, _ = run_quiet(spec['toolchain'])
        if not ok:
            notes.append(f'{lang}: NOT MEASURED (no toolchain: {" ".join(spec["toolchain"])})')
            continue
        for step in spec['build']:
            ok, out = run_quiet(step)
            if not ok:
                raise SystemExit(f'building the {lang} runner failed:\n{out}')
        commands[lang] = _BUILT[lang] = (command(spec['run']), set(spec['actions']),
                                         set(spec.get('services', ['client'])))
    return commands, notes


def all_runners() -> list[str]:
    return sorted(p.parent.name for p in (ROOT / 'runners').glob('*/runner.json'))


def runner_services(lang: str) -> set[str]:
    spec = json.loads((ROOT / 'runners' / lang / 'runner.json').read_text())
    return set(spec.get('services', ['client']))


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------

# The other user of the cases that need root (`requires: ["root"]`):
# nobody, which every Linux has.
OTHER_UID = 65534


def is_root() -> bool:
    return PLATFORM == 'linux' and os.geteuid() == 0


def missing_requirements(case: dict) -> list[str]:
    """What this host lacks for [case]: `root` (Linux, run as root, so a
    second user is available), `nonroot` (not run as root: the user's own
    files are no root's)."""
    lacks = []
    for r in case.get('requires', []):
        if r == 'root' and not is_root():
            lacks.append(r)
        elif r == 'nonroot' and PLATFORM != 'windows' and os.geteuid() == 0:
            lacks.append(r)
    return lacks


def remove_runtime(rt: pathlib.Path):
    """[rt] gone, also when a case made it a link (`tamper` `link`), with the
    folders beside it (the record, the empty candidate)."""
    real = rt.with_name(rt.name + '-real')
    for path in (rt, real, rt.with_name(rt.name + '-rec'), rt.with_name(rt.name + '-empty')):
        if path.is_symlink():
            path.unlink()
        else:
            shutil.rmtree(path, ignore_errors=True)


def tamper(rt: pathlib.Path, steps: list[dict]):
    """The case's `tamper` steps on its runtime directory, after the fake
    service is ready (protocol.md 3.3): `{chmod: {path, mode}}` (an octal
    string), `{chown: {path, user}}` (`other` or `self`; root only),
    `{link: true}` (the directory moved to `<n>-real` and a link left in
    its place), `{write: {path, text}}`, `{remove: path}`. A `path` is
    relative to the runtime directory, `.` the directory itself."""
    for step in steps:
        if 'chmod' in step:
            os.chmod(rt / step['chmod']['path'], int(step['chmod']['mode'], 8))
        elif 'chown' in step:
            uid = OTHER_UID if step['chown']['user'] == 'other' else os.geteuid()
            os.chown(rt / step['chown']['path'], uid, uid, follow_symlinks=False)
        elif step.get('link'):
            real = rt.with_name(rt.name + '-real')
            rt.rename(real)
            rt.symlink_to(real.name, target_is_directory=True)
        elif 'write' in step:
            (rt / step['write']['path']).write_text(step['write']['text'], encoding='utf-8')
        elif 'remove' in step:
            target = rt / step['remove']
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        else:
            raise SystemExit(f'unknown tamper step {step}')


def run_case(runner, lines: Lines, case: dict, index: int, validate,
             service: str = 'client') -> list[str]:
    # One folder per driver and case: drivers of several runners may run at
    # once.
    runtime = f'ztmp/rt/{os.getpid()}-{index}'
    rt = ROOT / runtime
    remove_runtime(rt)
    rt.mkdir(parents=True)
    record_dir = rt
    other = case.get('serviceUser') == 'other'
    if PLATFORM != 'windows':
        # The runtime directory is the user's alone (protocol.md 3.2), as a
        # client checks (3.3).
        os.chmod(rt, 0o700)
    if other:
        # The fake service runs as the other user (root only): it binds in
        # a directory of its own and writes its record beside it.
        record_dir = rt.with_name(rt.name + '-rec')
        record_dir.mkdir()
        for path in (rt, record_dir):
            os.chown(path, OTHER_UID, OTHER_UID)
    fake = None
    gateway = None
    if service == 'gateway':
        (rt / 'script.json').write_text(json.dumps(case.get('script', {})), encoding='utf-8')
        fake = spawn([str(ROOT / FAKE_GATEWAY), '--dir', runtime, '--script',
                      f'{runtime}/script.json', '--record', f'{runtime}/record.json',
                      '--tls-cert', f'{GATEWAY_TLS}_cert.pem',
                      '--tls-key', f'{GATEWAY_TLS}_key.pem'])
        ready = Lines(fake.stdout).next(60) or ''
        if not ready.startswith('ready '):
            fake.kill()
            return ['the fake gateway did not start']
        gateway = json.loads(ready[len('ready '):])
    elif not case.get('noService'):
        (rt / 'script.json').write_text(json.dumps(case.get('script', {})), encoding='utf-8')
        record_path = f'{runtime}{"-rec" if other else ""}/record.json'
        cmd = [str(ROOT / FAKE), '--dir', runtime, '--script', f'{runtime}/script.json',
               '--record', record_path]
        if case.get('transport'):
            cmd += ['--transport', case['transport']]
        if other:
            os.chown(rt / 'script.json', OTHER_UID, OTHER_UID)
            fake = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, text=True, encoding='utf-8',
                                    errors='replace', user=OTHER_UID, group=OTHER_UID,
                                    extra_groups=[])
        else:
            fake = spawn(cmd)
        if Lines(fake.stdout).next(30) != 'ready':
            fake.kill()
            return ['the fake service did not start']
    if case.get('tamper'):
        tamper(rt, case['tamper'])
    problems = []
    try:
        request = {'case': case['name'], 'runtimeDir': runtime, 'action': case['action']}
        if case.get('environment'):
            # Variables the library reads for this case only (the node
            # service's TSM_NODE_SERVICE, protocol.md 3.3), beside
            # TSM_RUNTIME_DIR; {runtimeDir} names the case's runtime
            # directory, {emptyDir} a second one of the user's own that holds
            # nothing, {listSep} the separator of a TSM_RUNTIME_DIR list
            # (protocol.md 3.1).
            empty = f'{runtime}-empty'
            if any('{emptyDir}' in str(v) for v in case['environment'].values()):
                (ROOT / empty).mkdir(exist_ok=True)
                if PLATFORM != 'windows':
                    os.chmod(ROOT / empty, 0o700)
            request['environment'] = {
                name: str(value)
                .replace('{runtimeDir}', runtime)
                .replace('{emptyDir}', empty)
                .replace('{listSep}', ';' if PLATFORM == 'windows' else ':')
                for name, value in case['environment'].items()
            }
        if gateway is not None:
            # The fake gateway's address, group, approver keys, KMS
            # endpoints and the environment a function would have.
            request['gateway'] = gateway
        runner.stdin.write(json.dumps(request) + '\n')
        runner.stdin.flush()
        line = lines.next(60)
    except (BrokenPipeError, OSError) as e:
        line = None
        problems.append(f'the runner is gone: {e}')
    record = {'connections': 0, 'received': []}
    if fake is not None:
        fake.stdin.close()
        try:
            fake.wait(30)
        except subprocess.TimeoutExpired:
            fake.kill()
        if (record_dir / 'record.json').exists():
            record = json.loads((record_dir / 'record.json').read_text(encoding='utf-8'))
    if line is None:
        return problems or ['no result line from the runner']
    try:
        answer = json.loads(line)
    except json.JSONDecodeError:
        return [f'not a result line: {line[:200]}']
    if answer.get('case') != case['name']:
        problems.append(f'result line for {answer.get("case")!r}')
    expect = case['expect']
    if canonical(answer.get('result')) != canonical(expect['result']):
        problems.append(f'result {canonical(answer.get("result"))}\n'
                        f'      expected {canonical(expect["result"])}')
    received = [r.get('message', {'invalid': r.get('invalid')}) for r in record['received']]
    paths = [r.get('path') for r in record['received']]
    if 'sent' in expect and not subset(expect['sent'], received):
        problems.append(f'sent {canonical(received)}\n      expected {canonical(expect["sent"])}')
    sent_ops = {m.get('op') for m in received}
    for op in expect.get('notSent', []):
        if op in sent_ops:
            problems.append(f'the client sent {op}, which it must refuse locally')
    if 'connections' in expect and record['connections'] != expect['connections']:
        problems.append(f'{record["connections"]} connections, expected {expect["connections"]}')
    for i, message in enumerate(received):
        if 'invalid' in message and len(message) == 1:
            problems.append(f'frame {i} sent by the client is invalid: {message["invalid"]}')
            continue
        problems += [f'frame {i}: {p}' for p in validate(message, paths[i])]
    remove_runtime(rt)
    return problems


def cmd_run(args) -> int:
    validate, _ = schema_validator()
    runners = args.runner or all_runners()
    commands, notes = build(runners)
    tables = load_services(args.table)
    if any(service == 'gateway' for service, _ in tables.values()) and any(
            'gateway' in commands[lang][2] for lang in runners if lang in commands):
        build_gateway()
    failures = 0
    summary = []
    for lang in runners:
        if lang not in commands:
            continue
        run_command, supported, services = commands[lang]
        program = pathlib.Path(run_command[0])
        if not program.is_absolute() and len(program.parts) > 1:
            # A path in conformance/ (a built runner): Windows' CreateProcess
            # resolves a relative program against this process's directory,
            # not cwd, so it is made absolute here.
            run_command = [str(ROOT / program)] + run_command[1:]
        runner = spawn(run_command)
        lines = Lines(runner.stdout)
        passed = failed = skipped = unsupported = 0
        index = 0
        for table, (service, cases) in tables.items():
            if service not in services:
                continue
            for case in cases:
                if args.case and case['name'] != args.case:
                    continue
                platforms = case.get('platforms')
                if platforms and PLATFORM not in platforms:
                    skipped += 1
                    if args.verbose:
                        print(f'  skip  {lang} {table}: {case["name"]} (only {", ".join(platforms)})')
                    continue
                needs = missing_requirements(case)
                if needs:
                    skipped += 1
                    if args.verbose:
                        print(f'  skip  {lang} {table}: {case["name"]} (needs {", ".join(needs)})')
                    continue
                used = {n['do'] for n in walk(case['action'])
                        if isinstance(n, dict) and 'do' in n} - {'pause'}
                if used - supported:
                    unsupported += 1
                    print(f'  n/a   {lang} {table}: {case["name"]} (the library has no '
                          f'{", ".join(sorted(used - supported))})')
                    continue
                index += 1
                problems = run_case(runner, lines, case, index, validate, service)
                if problems:
                    failed += 1
                    print(f'  FAIL  {lang} {table}: {case["name"]}')
                    for p in problems:
                        print(f'        {p}')
                else:
                    passed += 1
                    if args.verbose:
                        print(f'  ok    {lang} {table}: {case["name"]}')
        try:
            runner.stdin.close()
        except (BrokenPipeError, OSError):
            pass  # the runner ended early; its cases are reported failed
        try:
            runner.wait(30)
        except subprocess.TimeoutExpired:
            runner.kill()
        failures += failed
        summary.append(f'{lang}: {passed} passed, {failed} failed, {skipped} not for '
                       f'{PLATFORM}{"" if is_root() else " or not root"}, '
                       f'{unsupported} not offered by the library')
    # This driver's runtime directories only: the drivers of other runners
    # may still be running cases in theirs.
    for own in (ROOT / 'ztmp' / 'rt').glob(f'{os.getpid()}-*'):
        shutil.rmtree(own, ignore_errors=True)
    for line in summary + notes:
        print(line)
    unmeasured = len(notes) > 0
    ok = failures == 0 and not (unmeasured and args.strict) and commands
    print('CONFORMANCE ' + ('GREEN' if ok else 'RED') +
          (' (some runners NOT MEASURED)' if unmeasured else ''))
    return 0 if ok else 1


# --------------------------------------------------------------------------
# gen: the reference table from the protocol's vectors
# --------------------------------------------------------------------------

def references_table() -> dict:
    vectors = json.loads((PROTOCOL / 'vectors' / 'references.json').read_text(encoding='utf-8'))
    cases = []
    for c in vectors['valid']:
        cases.append({'name': f'parse {c["input"][:60]}', 'noService': True,
                      'action': {'do': 'parse', 'ref': c['input']},
                      'expect': {'result': {'parsed': c['parsed'], 'canonical': c['canonical']}}})
    for c in vectors['invalid']:
        cases.append({'name': f'refuse {c["input"][:60]} ({c["reason"]})', 'noService': True,
                      'action': {'do': 'parse', 'ref': c['input']},
                      'expect': {'result': {'error': {'kind': 'malformed',
                                                      'reason': c['reason']}}}})
    for c in vectors['format']:
        cases.append({'name': f'format {c["formatted"][:60]}', 'noService': True,
                      'action': {'do': 'format', 'parsed': c['parsed']},
                      'expect': {'result': {'formatted': c['formatted']}}})
    return {'note': 'Generated by tool/conformance.py gen from protocol/vectors/references.json; '
                    'do not edit.', 'cases': cases}


def references_realms_table() -> dict:
    """The realm grammar (protocol.md 4.8): every case parsed with the
    feature `realms` on (`"realms": true`), the parse result with `realm` and
    `realmGiven`; the cases whose outcome the feature changes, parsed both
    ways and compared by their canonical form alone (`"canonicalOnly": true`);
    formatting with a realm."""
    vectors = json.loads((PROTOCOL / 'vectors' / 'references_realms.json')
                         .read_text(encoding='utf-8'))
    cases = []
    for c in vectors['valid']:
        cases.append({'name': f'parse {c["input"][:60]}', 'noService': True,
                      'action': {'do': 'parse', 'ref': c['input'], 'realms': True},
                      'expect': {'result': {'parsed': c['parsed'], 'canonical': c['canonical']}}})
    for c in vectors['invalid']:
        cases.append({'name': f'refuse {c["input"][:60]} ({c["reason"]})', 'noService': True,
                      'action': {'do': 'parse', 'ref': c['input'], 'realms': True},
                      'expect': {'result': {'error': {'kind': 'malformed',
                                                      'reason': c['reason']}}}})
    for c in vectors['changed']:
        for realms, outcome in ((False, c['withoutRealms']), (True, c['withRealms'])):
            result = ({'canonical': outcome['canonical']} if 'canonical' in outcome
                      else {'error': {'kind': 'malformed', 'reason': outcome['reason']}})
            cases.append({'name': f'{"with" if realms else "without"} realms {c["input"][:60]}',
                          'noService': True,
                          'action': {'do': 'parse', 'ref': c['input'], 'realms': realms,
                                     'canonicalOnly': True},
                          'expect': {'result': result}})
    for c in vectors['format']:
        cases.append({'name': f'format {c["formatted"][:60]}', 'noService': True,
                      'action': {'do': 'format', 'parsed': c['parsed']},
                      'expect': {'result': {'formatted': c['formatted']}}})
    return {'note': 'Generated by tool/conformance.py gen from '
                    'protocol/vectors/references_realms.json; do not edit.', 'cases': cases}


def generated_tables() -> dict[str, dict]:
    """{file name: table} of every generated table."""
    return {GENERATED: references_table(), GENERATED_REALMS: references_realms_table()}


def cmd_gen(args) -> int:
    status = 0
    for name, table in generated_tables().items():
        text = json.dumps(table, indent=1, ensure_ascii=False) + '\n'
        path = CASES / name
        if args.check:
            if not path.exists() or path.read_text(encoding='utf-8') != text:
                print(f'{path.name} is not what gen writes now')
                status = 1
            else:
                print(f'{path.name} current')
            continue
        path.write_text(text, encoding='utf-8')
        print(f'wrote {path}')
    return status


# --------------------------------------------------------------------------
# coverage
# --------------------------------------------------------------------------

def walk(value):
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)


# What the gateway table must expect (protocol.md 6.30): every reason a
# client refuses a session for, and every way a bundle does not open.
GATEWAY_SESSION_REASONS = ('group', 'member', 'signature', 'tls', 'expired')
BUNDLE_ERRORS = ('expired', 'sealed', 'kms')


def gateway_coverage(cases: list[dict]) -> list[str]:
    actions, reasons, bundle_errors = set(), set(), set()
    for case in cases:
        for node in walk(case['action']):
            if isinstance(node, dict) and 'do' in node:
                actions.add(node['do'])
        for node in walk(case['expect']['result']):
            if isinstance(node, dict) and isinstance(node.get('error'), dict):
                error = node['error']
                if error.get('kind') == 'session':
                    reasons.add(error.get('reason'))
                if case['action'].get('do') == 'bundle':
                    bundle_errors.add(error.get('kind'))
    problems = [f'no gateway case uses the action {a}'
                for a in ('gateway', 'bundle') if a not in actions]
    problems += [f'no gateway case expects a session refused for {r}'
                 for r in GATEWAY_SESSION_REASONS if r not in reasons]
    problems += [f'no bundle case expects the error {k}'
                 for k in BUNDLE_ERRORS if k not in bundle_errors]
    return problems


def cmd_coverage(args) -> int:
    _, schemas = schema_validator()
    services = load_services()
    tables = {t: cases for t, (service, cases) in services.items() if service == 'client'}
    gateway_cases = [c for service, cases in services.values() if service == 'gateway'
                     for c in cases]
    kinds_seen, sent_ops, served_ops, actions = set(), set(), set(), set()
    for cases in tables.values():
        for case in cases:
            for node in walk(case['expect']['result']):
                if isinstance(node, dict) and isinstance(node.get('error'), dict):
                    kinds_seen.add(node['error'].get('kind'))
            for pattern in case['expect'].get('sent', []):
                if isinstance(pattern, dict) and 'op' in pattern:
                    sent_ops.add(pattern['op'])
            script = case.get('script', {})
            if not case.get('noService'):
                served_ops.add('welcome')
            for node in walk(script):
                if isinstance(node, dict):
                    if isinstance(node.get('send'), dict):
                        served_ops.add(node['send'].get('op'))
                    if 'file' in node and isinstance(node['file'], dict):
                        served_ops.update({'file', 'end'})
            for node in walk(case['action']):
                if isinstance(node, dict) and 'do' in node:
                    actions.add(node['do'])
    problems = []
    # The kinds no one sends, which every library adds (protocol.md 3, 3.3).
    kinds = (set(schemas['common']['$defs']['errorKind']['enum'])
             | {'not_running', 'service_untrusted'})
    for kind in sorted(kinds - kinds_seen):
        problems.append(f'no case expects the error kind {kind}')
    for op, schema in sorted(schemas.items()):
        meta = schema.get('x-tsm', {})
        if meta.get('endpoint') not in ('client', 'any'):
            continue
        if op in NOT_A_LIBRARY_CALL:
            print(f'  not covered by design: {op} — {NOT_A_LIBRARY_CALL[op]}')
            continue
        seen = sent_ops if meta['direction'] == 'c2s' else served_ops
        if op not in seen:
            problems.append(f'no case {"sends" if meta["direction"] == "c2s" else "serves"} {op}')
    for action in ('connect', 'get', 'getMany', 'getFile', 'parse', 'format',
                   'concurrent', 'sequence'):
        if action not in actions:
            problems.append(f'no case uses the action {action}')
    problems += gateway_coverage(gateway_cases)
    for p in problems:
        print('FAIL', p)
    print(f'coverage: {len(kinds_seen & kinds)}/{len(kinds)} error kinds, '
          f'{sum(len(c) for c in tables.values())} client cases, '
          f'{len(gateway_cases)} gateway cases: {"OK" if not problems else "RED"}')
    return 1 if problems else 0


# --------------------------------------------------------------------------
# parity
# --------------------------------------------------------------------------

DEFAULT_MUTATIONS = [
    # An expectation: the value a case expects.
    ('get', r'"text": "demo-password-1"', '"text": "demo-password-2"'),
    # An input: the value the fake service sends (the expectation unchanged).
    ('get', r'"value": "demo-password-1"', '"value": "demo-password-9"'),
    # Who answers (protocol.md 3.3): an expected reason, then a tampered
    # directory left as it should be, so the client connects.
    ('trust', r'("name": "the runtime directory is open to others"(?:.*\n)+?\s*"reason": )"mode"',
     r'\1"owner"'),
    ('trust', r'("name": "the runtime directory is open to others"(?:.*\n)+?\s*"mode": )"755"',
     r'\1"700"'),
    # A node service (TSM_NODE_SERVICE=1): the variable unset, a library
    # checks the user's own endpoint and connects.
    ('trust', r'("name": "a node service: the user\'s own endpoint is no root\'s"(?:.*\n)+?\s*"TSM_NODE_SERVICE": )"1"',
     r'\1"0"'),
    # The gateway (protocol.md 6.30): an expected value, then the gateway's
    # cues left as they should be (a member not removed, a session not
    # forgotten, a bundle not changed), each of which a library must notice.
    ('gateway', r'("name": "a value\'s field"(?:.*\n)+?\s*"text": )"demo-user"',
     r'\1"demo-user-2"'),
    ('gateway', r'"member": "removed"', '"member": "active"'),
    ('gateway', r'"forgetAfterCalls": 1', '"forgetAfterCalls": 2'),
    ('gateway', r'"tamper": true', '"tamper": false'),
    # The restart (protocol.md 6.31): a service and a gateway down longer
    # than the default retry window (10 s), so a library that retries for
    # its window, and no longer, goes red.
    ('client', r'"downMs": 1500', '"downMs": 12000'),
    # Realms (protocol.md 4.8): a realm a parse result expects, the value a
    # realm reference is answered with, and the realm a value is read in.
    ('references_realms', r'"realm": "my-realm_2"', '"realm": "my-realm_3"'),
    ('realms', r'"value": "acme-user"', '"value": "acme-user-2"'),
    # Environment profiles (protocol.md 5.9): the value read under a changed
    # profile's new plan, and the getMany that must name the plan's digest.
    ('profiles', r'"value": "prod-db-url-2"', '"value": "prod-db-url-3"'),
    ('profiles', r'("name": "loadProfile reads the plan, then every value in one getMany(?:.*\n)+?\s*"digest": )"3{64}"(\s*\}\s*\}\s*\]\s*\})',
     r'\1"5555555555555555555555555555555555555555555555555555555555555555"\2'),
    ('realms', r'("name": "a realm binding is sent as written"(?:.*\n)+?\s*"realm": )"acme"', r'\1"acmf"'),
    ('gateway', r'"downMs": 1500', '"downMs": 12000'),
    # Generated entries (protocol.md 5.10): the timeout a generate must send
    # as given (the sent frame's, not the action's).
    ('generate', r'"timeoutMs": 5000(\s*\}\s*\])', r'"timeoutMs": 5001\1'),
    # Requested entries (protocol.md 5.11): a field the state answers set.
    ('requests', r'"Token": "set"', '"Token": "empty"'),
    # Configuration entries (protocol.md 5.13): a field a case expects.
    ('config', r'"reverseDns": "org.example"(\s*\},\s*"revision")', r'"reverseDns": "org.example2"\1'),
    # The vault listing (protocol.md 5.14): a kind a case expects.
    ('vaults', r'("vaults": \[\s*\{\s*"store": "shop-dev",\s*)"kind": "development"', r'\1"kind": "personal"'),
    # Fingerprints (protocol.md 5.12): the comparison a case expects.
    ('fingerprints', r'"same": true(\s*,\s*"fingerprint": "tsmfp1:63c6[0-9a-f]*",\s*"revision")', r'"same": false\1'),
]


def cmd_parity(args) -> int:
    mutations = ([(args.table, args.from_, args.to)] if args.from_ else DEFAULT_MUTATIONS)
    runners = args.runner or all_runners()
    services = {t: service for t, (service, _) in load_services().items()}
    stayed_green = []
    for table, pattern, replacement in mutations:
        path = CASES / f'{table}.json'
        original = path.read_text(encoding='utf-8')
        hits = len(re.findall(pattern, original))
        if hits != 1:
            print(f'{table}: the mutation {pattern!r} matches {hits} times, not once')
            return 2
        try:
            path.write_text(re.sub(pattern, replacement, original), encoding='utf-8')
            for lang in runners:
                if services[table] not in runner_services(lang):
                    continue
                ns = argparse.Namespace(runner=[lang], table=[table], case=None, strict=True,
                                        verbose=False)
                with open(os.devnull, 'w') as sink:
                    saved = sys.stdout
                    sys.stdout = sink
                    try:
                        status = cmd_run(ns)
                    finally:
                        sys.stdout = saved
                verdict = 'red' if status != 0 else 'GREEN'
                print(f'  {lang} with {table}: {pattern} -> {replacement}: {verdict}')
                if status == 0:
                    stayed_green.append(lang)
        finally:
            path.write_text(original, encoding='utf-8')
    print('PARITY ' + ('OK: every runner went red' if not stayed_green
                       else f'FAILED: {sorted(set(stayed_green))} stayed green'))
    return 0 if not stayed_green else 1


def cmd_all(args) -> int:
    import unittest
    suite = unittest.defaultTestLoader.loadTestsFromName('test_conformance')
    status = 0 if unittest.TextTestRunner(verbosity=0).run(suite).wasSuccessful() else 1
    status |= cmd_gen(argparse.Namespace(check=True))
    status |= cmd_coverage(args)
    status |= cmd_run(argparse.Namespace(runner=args.runner, table=None, case=None,
                                         strict=True, verbose=False))
    print('ALL ' + ('GREEN' if status == 0 else 'RED'))
    return status


def tolerant_output(stream) -> None:
    """Lets [stream] write what its encoding cannot (a Windows console's
    cp1252 and a case name with an emoji) as backslash escapes instead of
    ending the run."""
    reconfigure = getattr(stream, 'reconfigure', None)
    if reconfigure is not None:
        reconfigure(errors='backslashreplace')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run')
    run.add_argument('--runner', action='append')
    run.add_argument('--table', action='append')
    run.add_argument('--case')
    run.add_argument('--strict', action='store_true')
    run.add_argument('--verbose', '-v', action='store_true')
    gen = sub.add_parser('gen')
    gen.add_argument('--check', action='store_true')
    sub.add_parser('coverage')
    parity = sub.add_parser('parity')
    parity.add_argument('--runner', action='append')
    parity.add_argument('--table')
    parity.add_argument('--from', dest='from_')
    parity.add_argument('--to')
    every = sub.add_parser('all')
    every.add_argument('--runner', action='append')
    args = parser.parse_args()
    tolerant_output(sys.stdout)
    tolerant_output(sys.stderr)
    return {'run': cmd_run, 'gen': cmd_gen, 'coverage': cmd_coverage,
            'parity': cmd_parity, 'all': cmd_all}[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
