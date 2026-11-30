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

    def test_the_reference_table_is_current(self):
        text = json.dumps(c.references_table(), indent=1, ensure_ascii=False) + '\n'
        self.assertEqual((c.CASES / c.GENERATED).read_text(encoding='utf-8'), text)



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


if __name__ == '__main__':
    unittest.main()
