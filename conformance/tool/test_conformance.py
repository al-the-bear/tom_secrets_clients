#!/usr/bin/env python3
# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Self-test of the conformance driver's comparison rules.

    python3 conformance/tool/test_conformance.py
"""
import json
import subprocess
import sys
import unittest

import conformance as c


class Subset(unittest.TestCase):
    def test_members_and_absent(self):
        self.assertTrue(c.subset({'op': 'get'}, {'op': 'get', 'id': 3}))
        self.assertFalse(c.subset({'op': 'get'}, {'op': 'getMany'}))
        self.assertTrue(c.subset({'field': '$absent'}, {'op': 'get'}))
        self.assertFalse(c.subset({'field': '$absent'}, {'field': 'UserName'}))
        self.assertTrue(c.subset({'id': '$any'}, {'id': 9}))
        self.assertFalse(c.subset({'id': '$any'}, {}))

    def test_lists_have_equal_length(self):
        self.assertTrue(c.subset([{'op': 'hello'}], [{'op': 'hello', 'protocol': 1}]))
        self.assertFalse(c.subset([{'op': 'hello'}], [{'op': 'hello'}, {'op': 'get'}]))
        self.assertFalse(c.subset([1, 2], [2, 1]))

    def test_nested(self):
        self.assertTrue(c.subset({'client': {'name': 'x'}},
                                 {'client': {'name': 'x', 'language': 'dart'}}))
        self.assertFalse(c.subset({'client': {'name': 'x'}}, {'client': 'x'}))


class Canonical(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        self.assertEqual(c.canonical({'b': 1, 'a': [{'d': 1, 'c': 2}]}),
                         c.canonical(json.loads('{"a":[{"c":2,"d":1}],"b":1}')))


class Tables(unittest.TestCase):
    def test_every_case_is_well_formed(self):
        names = set()
        for table, cases in c.load_tables().items():
            for case in cases:
                with self.subTest(table=table, case=case.get('name')):
                    self.assertIn('name', case)
                    self.assertNotIn((table, case['name']), names, 'a name twice')
                    names.add((table, case['name']))
                    self.assertIn('do', case['action'])
                    self.assertIn('result', case['expect'])
                    self.assertTrue(case.get('noService') or 'script' in case)
                    for p in case.get('platforms', []):
                        self.assertIn(p, ('linux', 'macos', 'windows'))

    def test_the_reference_tables_are_current(self):
        for name, table in c.generated_tables().items():
            text = json.dumps(table, indent=1, ensure_ascii=False) + '\n'
            self.assertEqual((c.CASES / name).read_text(encoding='utf-8'), text, name)



class ChildOutput(unittest.TestCase):
    """What a runner or the fake service writes reaches the driver as lines:
    a byte UTF-8 cannot decode (a Windows message in the system's code
    page) is replaced, never the end of the reading thread, which left the
    child blocked on a full pipe."""

    def test_an_undecodable_byte_is_a_line_and_the_end_follows(self):
        child = c.spawn([sys.executable, '-c',
                         'import sys; sys.stdout.buffer.write(b"bad \\xfc\\n'
                         'ok\\n"); sys.stdout.flush()'])
        lines = c.Lines(child.stdout)
        self.assertEqual(lines.next(10), 'bad \ufffd')
        self.assertEqual(lines.next(10), 'ok')
        self.assertIsNone(lines.next(10))
        child.wait(10)
        child.stdin.close()
        child.stdout.close()

    def test_the_python_runner_speaks_utf8_whatever_the_console_does(self):
        # The runner's line, non-ASCII, as it writes it with a code page
        # that is not UTF-8 (cp1252, Windows' default for a pipe).
        child = c.spawn(
            [sys.executable, '-c',
             'import sys; sys.path.insert(0, "runners/python"); '
             'import runner; runner.use_utf8(); '
             'sys.stdout.write(runner.canonical({"v": "\u00fc\u4e2d"}) + "\\n"); '
             'sys.stdout.flush()'],
            env={**__import__('os').environ, 'PYTHONIOENCODING': 'cp1252'})
        self.assertEqual(c.Lines(child.stdout).next(10),
                         '{"v":"\u00fc\u4e2d"}')
        child.wait(10)
        child.stdin.close()
        child.stdout.close()


class Output(unittest.TestCase):
    def test_a_case_name_the_console_cannot_encode_is_escaped(self):
        # A Windows console is often cp1252: `-v` prints case names such as
        # an emoji reference, which must not end the run.
        import io
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding='cp1252')
        c.tolerant_output(out)
        print('  ok    rust references: parse fleet/\U0001f600', file=out)
        out.flush()
        self.assertIn(b'\\U0001f600', raw.getvalue())


class Tamper(unittest.TestCase):
    """The steps a case applies to its runtime directory (protocol.md 3.3)."""

    def setUp(self):
        self.rt = c.ROOT / 'ztmp' / 'rt' / 'selftest'
        c.remove_runtime(self.rt)
        self.rt.mkdir(parents=True)

    def tearDown(self):
        c.remove_runtime(self.rt)

    @unittest.skipIf(c.PLATFORM == 'windows', 'modes and links are POSIX')
    def test_mode_link_write_remove(self):
        import os
        import stat
        c.tamper(self.rt, [{'chmod': {'path': '.', 'mode': '755'}},
                           {'write': {'path': 'client.sock', 'text': ''}}])
        self.assertEqual(stat.S_IMODE(os.lstat(self.rt).st_mode), 0o755)
        self.assertTrue((self.rt / 'client.sock').is_file())
        c.tamper(self.rt, [{'link': True}])
        self.assertTrue(self.rt.is_symlink())
        self.assertTrue((self.rt / 'client.sock').is_file())
        # A link left in the runtime directory's place is removed with what
        # it points to, so the next case starts from nothing.
        c.remove_runtime(self.rt)
        self.assertFalse(self.rt.exists() or self.rt.is_symlink())
        self.assertFalse(self.rt.with_name('selftest-real').exists())
        self.rt.mkdir()
        c.tamper(self.rt, [{'remove': '.'}])
        self.assertFalse(self.rt.exists())

    def test_an_unknown_step_stops_the_run(self):
        with self.assertRaises(SystemExit):
            c.tamper(self.rt, [{'paint': 'blue'}])

    def test_root_cases_need_root_on_linux(self):
        case = {'requires': ['root']}
        self.assertEqual(c.missing_requirements(case), [] if c.is_root() else ['root'])
        self.assertEqual(c.missing_requirements({}), [])


class Services(unittest.TestCase):
    def test_tables_name_their_service(self):
        services = {t: service for t, (service, _) in c.load_services().items()}
        self.assertEqual(services['gateway'], 'gateway')
        self.assertEqual(services['get'], 'client')

    def test_runners_name_theirs(self):
        self.assertEqual(c.runner_services('python'), {'client'})
        self.assertEqual(c.runner_services('python_serverless'), {'gateway'})

    def test_placeholders(self):
        cmd = c.command(['{venv:demo}', 'a{pathsep}b', 'x{exe}'])
        self.assertTrue(cmd[0].endswith(('bin/python', 'python.exe')))
        self.assertIn('demo', cmd[0])
        self.assertEqual(cmd[1], 'a' + c.os.pathsep + 'b')
        self.assertEqual(cmd[2], 'x' + c.EXE)

    def test_gateway_coverage(self):
        cases = c.load_tables(['gateway'])['gateway']
        self.assertEqual(c.gateway_coverage(cases), [])
        without = [k for k in cases if 'member' not in json.dumps(k.get('script', {}))]
        self.assertIn('no gateway case expects a session refused for member',
                      c.gateway_coverage(without))

    def test_a_gateway_request_is_validated_by_its_path(self):
        validate, _ = c.schema_validator()
        auth = {'op': 'gateway.auth', 'proof': {'kind': 'kubernetes', 'jwt': 'x'},
                'nonce': 'A' * 43 + '='}
        self.assertEqual(validate(auth, '/v1/session'), [])
        self.assertTrue(validate(auth))  # not a client frame
        self.assertEqual(validate({'op': 'get', 'ref': 'team/Api/Token'}, '/v1/client'), [])
        self.assertTrue(validate({'op': 'get', 'ref': 'team/Api/Token'}, '/v1/other'))


if __name__ == '__main__':
    unittest.main()
