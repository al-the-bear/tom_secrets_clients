# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""KMS-sealed deploy bundles (protocol.md 6.30, L-C) and the KMS unwraps
that open them."""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._core import ServerlessError, Value, canonical_json, from_base64
from .identity import (
    Environment,
    aws_credentials_from_environment,
    azure_token,
    google_access_token,
    process_environment,
    send,
    sigv4,
)

BUNDLE_FORMAT = "tsm-bundle"
"""The format a bundle's header names."""

_MAX_HEADER = 4096
_HEADER_MEMBERS = {"created", "expires", "format", "id", "kms", "nonce", "version", "wrappedKey"}
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@dataclass(frozen=True)
class BundleHeader:
    """A bundle's header as read."""

    id: str
    provider: str
    """``aws``, ``gcp`` or ``azure``."""
    key: str
    """The KMS key at the provider."""
    created: datetime
    expires: datetime
    nonce: bytes
    wrapped_key: bytes
    aad: bytes = field(repr=False)
    """The header line, the associated data of the sealing."""
    cipher_offset: int
    created_text: str

    @property
    def data_key_id(self) -> str:
        """What the data key is bound to at the KMS: ``tsm-bundle:<id>``."""
        return f"tsm-bundle:{self.id}"


def read_bundle_header(data: bytes) -> BundleHeader:
    """The header ``data`` begins with, refusing (kind ``format``) what 6.30
    refuses: no header line within 4 KiB, not JSON, another format, members
    missing or extra, another version, a provider other than aws, gcp or
    azure, a nonce not 12 bytes, a time not ``YYYY-MM-DDTHH:MM:SSZ``, a
    header not in canonical form, no ciphertext."""

    def bad(why: str):
        raise ServerlessError("format", f"not a tsm bundle: {why}")

    end = bytes(data[: _MAX_HEADER + 1]).find(b"\n")
    if end < 0:
        bad("no header line")
    line = bytes(data[: end + 1])
    try:
        h = json.loads(line.decode("utf-8"))
    except ValueError:
        bad("the header is not JSON")
    if not isinstance(h, dict) or h.get("format") != BUNDLE_FORMAT:
        bad("the header names another format")
    if set(h) != _HEADER_MEMBERS or h.get("version") != 1 or isinstance(h.get("version"), bool):
        bad("the header's members or version")
    kms = h.get("kms")
    if (
        not isinstance(kms, dict)
        or len(kms) != 2
        or not isinstance(kms.get("key"), str)
        or not kms["key"]
        or kms.get("provider") not in ("aws", "gcp", "azure")
    ):
        bad("the KMS key")
    nonce, wrapped = from_base64(h.get("nonce")), from_base64(h.get("wrappedKey"))
    if nonce is None or wrapped is None or len(nonce) != 12:
        bad("the nonce or wrapped key")
    times = []
    for name in ("created", "expires"):
        t = h.get(name)
        if not isinstance(t, str) or not _TIMESTAMP.match(t):
            bad(name)
        try:
            times.append(datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc))
        except ValueError:
            bad(name)
    if not isinstance(h.get("id"), str) or not h["id"]:
        bad("id")
    if (canonical_json(h) + "\n").encode("utf-8") != line:
        bad("the header is not in canonical form")
    if len(data) < end + 1 + 16:
        bad("no ciphertext")
    return BundleHeader(h["id"], kms["provider"], kms["key"], times[0], times[1], nonce, wrapped, line, end + 1,
                        h["created"])


Unwrapper = Callable[[BundleHeader], bytes]
"""Unwraps a bundle's data key at the KMS key its header names, bound to the header's ``data_key_id``."""


class KmsUnwrapper:
    """Unwraps bundle data keys at the cloud KMS the header names (tom_core's
    key-encryption keys, which ``tsm bundle`` wraps with), with the
    process's cloud identity:

    - AWS KMS: Decrypt signed with SigV4, the encryption context
      ``{"tom-data-key": "tsm-bundle:<id>"}``; the region from the key ARN,
      else ``AWS_REGION``; ``AWS_ENDPOINT_URL_KMS`` names another endpoint;
    - Google Cloud KMS: ``:decrypt`` with the binding as additional
      authenticated data, the metadata server's token;
    - Azure Key Vault: ``unwrapkey`` of the key version the wrapped key
      names; the vault answers the frame len(id) || id || data key, whose id
      must be the binding; workload identity or the managed identity.
    """

    def __init__(self, env: Environment = process_environment, aws_endpoint: Optional[str] = None,
                 gcp_endpoint: Optional[str] = None, azure_endpoint: Optional[str] = None,
                 azure_algorithm: str = "RSA-OAEP-256", now: Optional[Callable[[], datetime]] = None):
        self.env = env
        self.aws_endpoint = aws_endpoint
        self.gcp_endpoint = gcp_endpoint
        self.azure_endpoint = azure_endpoint
        self.azure_algorithm = azure_algorithm
        self._now = now or (lambda: datetime.now(timezone.utc))

    def __call__(self, header: BundleHeader) -> bytes:
        if header.provider == "aws":
            return self._aws(header)
        if header.provider == "gcp":
            return self._gcp(header)
        return self._azure(header)

    @staticmethod
    def _field(data: bytes, name: str, who: str) -> bytes:
        value = json.loads(data).get(name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{who} answered no {name}")
        if name == "value":
            return _b64url(value)
        decoded = from_base64(value)
        if decoded is None:
            raise ValueError(f"{who} answered a {name} that is no base64")
        return decoded

    def _aws(self, h: BundleHeader) -> bytes:
        m = re.match(r"^arn:aws[^:]*:kms:([^:]+):", h.key)
        region = (m.group(1) if m else None) or self.env("AWS_REGION") or self.env("AWS_DEFAULT_REGION")
        if not region:
            raise ValueError("the AWS region is needed: a key ARN names it, else set AWS_REGION")
        url = (self.aws_endpoint or self.env("AWS_ENDPOINT_URL_KMS") or self.env("AWS_ENDPOINT_URL")
               or f"https://kms.{region}.amazonaws.com/")
        if not urllib.parse.urlsplit(url).path:
            url += "/"
        payload = json.dumps({
            "KeyId": h.key,
            "CiphertextBlob": _b64(h.wrapped_key),
            "EncryptionContext": {"tom-data-key": h.data_key_id},
        }).encode()
        headers = sigv4(aws_credentials_from_environment(self.env), region, "kms", "POST", url,
                        {"content-type": "application/x-amz-json-1.1", "x-amz-target": "TrentService.Decrypt"},
                        payload, self._now())
        del headers["host"]
        return self._field(send(url, "POST", headers, payload), "Plaintext", "AWS KMS")

    def _gcp(self, h: BundleHeader) -> bytes:
        endpoint = (self.gcp_endpoint or "https://cloudkms.googleapis.com/").rstrip("/")
        token = google_access_token(self.env)
        body = json.dumps({
            "ciphertext": _b64(h.wrapped_key),
            "additionalAuthenticatedData": _b64(h.data_key_id.encode()),
        }).encode()
        data = send(f"{endpoint}/v1/{h.key}:decrypt", "POST",
                    {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, body)
        return self._field(data, "plaintext", "Cloud KMS")

    def _azure(self, h: BundleHeader) -> bytes:
        key = urllib.parse.urlsplit(h.key)
        segments = key.path.strip("/").split("/")
        if len(segments) < 2 or segments[0] != "keys":
            raise ValueError("an Azure key is https://<vault>/keys/<name>[/<version>]")
        wrapped = h.wrapped_key
        n = wrapped[0] if wrapped else 0
        if n == 0 or len(wrapped) <= 1 + n:
            raise ValueError("the wrapped key names no Key Vault key version")
        version = wrapped[1:1 + n].decode("utf-8")
        base = urllib.parse.urlsplit(self.azure_endpoint) if self.azure_endpoint else key
        token = azure_token(self.env, "https://vault.azure.net")
        body = json.dumps({
            "alg": self.azure_algorithm,
            "value": _b64url_text(wrapped[1 + n:]),
        }).encode()
        data = send(f"{base.scheme}://{base.netloc}/keys/{segments[1]}/{version}/unwrapkey?api-version=7.4", "POST",
                    {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, body)
        return unframe_azure(self._field(data, "value", "Key Vault"), h.data_key_id, 32)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _b64url_text(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def unframe_azure(frame: bytes, key_id: str, key_length: int) -> bytes:
    """The data key a Key Vault frame holds for ``key_id``: the id's length
    in one byte, the id, the key (padded to a multiple of eight); an error
    when the frame records another id."""
    if not frame or len(frame) < 1 + frame[0] + key_length:
        raise ValueError("a short frame")
    n = frame[0]
    if frame[1:1 + n].decode("utf-8", "replace") != key_id:
        raise ValueError(f"the wrapped key was not wrapped for the data key {key_id}")
    return bytes(frame[1 + n:1 + n + key_length])


class Bundle:
    """An opened bundle: its values by reference, who it was sealed for
    (``subject``), when it was sealed and when it expires."""

    def __init__(self, header: BundleHeader, subject: str, values: Dict[str, Value]):
        self.header = header
        self.subject = subject
        self._values = values

    @property
    def refs(self) -> List[str]:
        """The references in the order they were sealed."""
        return list(self._values)

    def value(self, ref: str) -> Value:
        """The value sealed under ``ref`` (exactly as ``tsm bundle`` was given
        it, ``<tsm reference>[#<field>]``); kind ``missing`` when it holds
        none."""
        try:
            return self._values[ref]
        except KeyError:
            raise ServerlessError("missing", f'the bundle holds no value at "{ref}": seal it with that reference') from None

    @staticmethod
    def open(data: bytes, unwrapper: Optional[Unwrapper] = None, now: Optional[datetime] = None,
             allow_expired: bool = False) -> "Bundle":
        """Opens the bundle ``data``: its data key unwrapped by the KMS key
        its header names (one call; default :class:`KmsUnwrapper` with the
        process's cloud identity), the plaintext opened with AES-256-GCM
        under it with the header line as associated data. Failures are a
        :class:`ServerlessError` of kind ``format``, ``expired``, ``kms`` or
        ``sealed``."""
        h = read_bundle_header(data)
        if not allow_expired and h.expires <= (now or datetime.now(timezone.utc)):
            raise ServerlessError("expired", f"the bundle expired at {h.expires.strftime('%Y-%m-%dT%H:%M:%SZ')}: "
                                  "deploy a new one (tsm bundle)")
        try:
            data_key = bytearray((unwrapper or KmsUnwrapper())(h))
        except Exception as e:  # the KMS's answer or failure, whatever its type
            raise ServerlessError(
                "kms",
                f"the KMS key {h.provider}:{h.key} did not unwrap the bundle's data key ({e}): this function's "
                "identity may not decrypt with it, or the key is disabled",
            ) from None
        try:
            if len(data_key) != 32:
                raise ServerlessError("kms", f"the KMS answered a data key of {len(data_key)} bytes")
            try:
                plain = bytearray(AESGCM(bytes(data_key)).decrypt(h.nonce, bytes(data[h.cipher_offset:]), h.aad))
            except InvalidTag:
                raise ServerlessError(
                    "sealed",
                    "the bundle does not open under its data key: it was changed, or its header belongs to another "
                    "bundle",
                ) from None
        finally:
            for i in range(len(data_key)):
                data_key[i] = 0
        try:
            body = json.loads(bytes(plain).decode("utf-8"))
        except ValueError:
            raise ServerlessError("format", "the bundle's plaintext is not JSON") from None
        finally:
            for i in range(len(plain)):
                plain[i] = 0
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("subject"), str)
            or not isinstance(body.get("values"), list)
            or body.get("created") != h.created_text
        ):
            raise ServerlessError("format", "the bundle's plaintext is not {created, subject, values}")
        values: Dict[str, Value] = {}
        for v in body["values"]:
            if (
                not isinstance(v, dict)
                or not isinstance(v.get("ref"), str)
                or not isinstance(v.get("value"), str)
                or not isinstance(v.get("version"), str)
                or v.get("encoding") not in (None, "base64")
            ):
                raise ServerlessError("format", "a value of the bundle is not {ref, value, version[, encoding]}")
            binary = v.get("encoding") == "base64"
            raw = from_base64(v["value"]) if binary else v["value"].encode("utf-8")
            if raw is None:
                raise ServerlessError("format", "a binary value of the bundle is no base64")
            values[v["ref"]] = Value(raw, not binary, v["version"])
        return Bundle(h, body["subject"], values)

    @staticmethod
    def open_file(path: Optional[str] = None, **options) -> "Bundle":
        """:meth:`open` of the file at ``path`` (default ``TSM_BUNDLE``, else
        ``secrets.tsmb``)."""
        file = path or os.environ.get("TSM_BUNDLE") or "secrets.tsmb"
        try:
            with open(file, "rb") as f:
                data = f.read()
        except OSError as e:
            raise ServerlessError("format", f"the bundle {file}: {e}") from None
        return Bundle.open(data, **options)
