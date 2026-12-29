# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""**[D]** Environment profiles (protocol.md 5.9): the ``profile.plan`` frame
vector read as a plan, never a value; a loaded profile's environment,
refusing a variable without its value. Demo data only."""

import json
import os
import unittest

import tsm
from tsm.value import SecretValue

_FRAMES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "protocol", "vectors", "frames.json"
)


def frame(op):
    with open(_FRAMES, encoding="utf-8") as f:
        frames = json.load(f)["frames"]
    return next(f["json"] for f in frames if f["json"].get("op") == op)


def value(text):
    return SecretValue.from_message("fleet/Db", {
        "op": "value", "value": text, "encoding": "utf8",
        "entry": {"store": "fleet", "uuid": "0123456789abcdef0123456789abcdef",
                  "source": "github", "fetchedAt": "2026-11-10T12:00:00Z"},
        "bound": {}, "version": {"modified": "2026-11-01T08:30:00Z", "revision": "r1"},
    })


class ProfileTest(unittest.TestCase):
    def test_the_plan_frame_reads_as_a_plan(self):
        plan = tsm.EnvPlan.from_message(frame("profile.plan"))
        self.assertEqual(plan.profile, "fleet/Profiles/Web")
        self.assertEqual(dict(plan.dimensions), {"env": "prod"})
        self.assertEqual(plan.description, "the demo web shop")
        self.assertEqual([v.name for v in plan.variables], ["DB_PASSWORD"])
        self.assertEqual(plan.variables[0].delivery, "pipe")
        self.assertEqual(dict(plan.variables[0].bound), {"env": "prod"})
        self.assertEqual(plan.request, {"ref": "fleet/Profiles/Web", "dims": {"env": "prod"},
                                        "digest": "0" * 64})

    def test_a_loaded_profile_gives_its_environment(self):
        plan = tsm.EnvPlan("p", {}, "", (
            tsm.EnvVariable("A", "a", "env", "p"),
            tsm.EnvVariable("B", "b", "file", "p"),
        ), "d")
        with tsm.LoadedProfile(plan, [tsm.SecretResult(value=value("one")),
                                      tsm.SecretResult(value=value("two"))]) as loaded:
            self.assertEqual(loaded.environment(), {"A": "one"})
            self.assertIsNone(loaded.first_error)
        failed = tsm.LoadedProfile(plan, [
            tsm.SecretResult(error=tsm.SecretsError(tsm.ErrorKind.DENIED, "no")),
            tsm.SecretResult(value=value("two")),
        ])
        self.assertIsNotNone(failed.first_error)
        with self.assertRaises(tsm.SecretsError):
            failed.environment()


if __name__ == "__main__":
    unittest.main()
