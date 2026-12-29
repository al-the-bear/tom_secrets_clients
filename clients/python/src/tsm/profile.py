# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""**[D]** Environment profiles as a client sees them (protocol.md 5.9): the
plan ``profile.resolve`` answers (never a value) and a profile loaded with
its values."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import ErrorKind, SecretsError
from .value import SecretResult

#: How a variable of a profile reaches the command.
DELIVERIES = ("env", "file", "pipe")


def _strings(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items() if isinstance(v, str)}


@dataclasses.dataclass(frozen=True)
class EnvVariable:
    """One variable of a plan: never a value."""

    name: str
    reference: str
    delivery: str
    profile: str
    bound: Mapping[str, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class EnvPlan:
    """The plan of a profile under its dimensions (``profile.plan``)."""

    profile: str
    dimensions: Mapping[str, str]
    description: str
    variables: Tuple[EnvVariable, ...]
    digest: str

    @classmethod
    def from_message(cls, m: Mapping[str, Any]) -> "EnvPlan":
        """The plan of a ``profile.plan`` message."""
        variables = []
        for v in m.get("variables") or []:
            x = v if isinstance(v, dict) else {}
            delivery = x.get("delivery")
            variables.append(
                EnvVariable(
                    name=str(x.get("name", "")),
                    reference=str(x.get("reference", "")),
                    delivery=delivery if delivery in DELIVERIES else "env",
                    profile=str(x.get("profile", "")),
                    bound=_strings(x.get("bound")),
                )
            )
        description = m.get("description")
        return cls(
            profile=str(m.get("profile", "")),
            dimensions=_strings(m.get("dimensions")),
            description=description if isinstance(description, str) else "",
            variables=tuple(variables),
            digest=str(m.get("digest", "")),
        )

    @property
    def request(self) -> Dict[str, Any]:
        """The ``profile`` member of a ``getMany`` reading its values."""
        return {"ref": self.profile, "dims": dict(self.dimensions), "digest": self.digest}


class LoadedProfile:
    """A profile loaded with its values: one result per variable of
    ``plan``, in its order. ``close`` (or ``with``) overwrites them."""

    def __init__(self, plan: EnvPlan, results: List[SecretResult]) -> None:
        self.plan = plan
        self.results = results

    @property
    def first_error(self) -> Optional[SecretsError]:
        """The first error, or None when every variable has its value."""
        return next((r.error for r in self.results if r.error is not None), None)

    def environment(self) -> Dict[str, str]:
        """The text values of the variables delivered by ``env``, by name:
        the environment to add to a child process (``{**os.environ,
        **loaded.environment()}``). Raises the first error, or a
        ``MALFORMED`` :class:`SecretsError` for a binary value."""
        env: Dict[str, str] = {}
        for variable, result in zip(self.plan.variables, self.results):
            if variable.delivery != "env":
                continue
            if result.error is not None:
                raise result.error
            value = result.value
            if value is None:
                raise SecretsError(ErrorKind.MALFORMED, f"{variable.name} has no value")
            if value.encoding == "base64":
                raise SecretsError(
                    ErrorKind.MALFORMED,
                    f"{variable.name} is binary and cannot be an environment variable",
                )
            env[variable.name] = value.text
        return env

    def close(self) -> None:
        """Overwrites every value."""
        for r in self.results:
            if r.value is not None:
                r.value.close()

    def __enter__(self) -> "LoadedProfile":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
