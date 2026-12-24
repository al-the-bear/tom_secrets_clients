# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The function's cloud identity: its AWS credentials and SigV4, the
platform proofs a gateway takes (protocol.md 6.27), and the Google and
Azure tokens a KMS call carries. Everything over ``urllib``."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, Mapping, Optional

from ._core import ServerlessError

Environment = Callable[[str], Optional[str]]
"""The environment as a lookup."""

Proof = Callable[[str], Dict[str, object]]
"""Makes the function's platform proof for a session whose binding is the
argument: ``{kind, request}`` for ``aws-sts``, ``{kind, jwt}`` for the
others."""


def process_environment(name: str) -> Optional[str]:
    """The process's environment (an empty variable counts as unset)."""
    return os.environ.get(name) or None


def environment_of(values: Mapping[str, str]) -> Environment:
    """An environment from a mapping."""
    return lambda name: values.get(name) or None


class HttpStatusError(Exception):
    """An HTTP answer that is not 2xx: the status and the body's start."""

    def __init__(self, status: int, body: str, url: str):
        super().__init__(f"{url} answered {status}: {body[:300]}")
        self.status = status
        self.body = body


def send(url: str, method: str = "GET", headers: Optional[Mapping[str, str]] = None,
         body: Optional[bytes] = None, timeout: float = 10.0) -> bytes:
    """Sends a request and answers the body of a 2xx answer; raises
    :class:`HttpStatusError` for another status and a
    :class:`ServerlessError` (``transport``) when nothing answers."""
    shown = url.split("?", 1)[0]
    request = urllib.request.Request(url, data=body, method=method, headers=dict(headers or {}))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as e:
        raise HttpStatusError(e.code, e.read().decode("utf-8", "replace"), shown) from None
    except (urllib.error.URLError, OSError) as e:
        raise ServerlessError("transport", f"{method} {shown}: {e}") from None


@dataclass(frozen=True)
class AwsCredentials:
    """AWS access keys, with a session token for temporary ones."""

    access_key_id: str
    secret_access_key: str
    session_token: Optional[str] = None


def aws_credentials_from_environment(env: Environment = process_environment) -> AwsCredentials:
    """The function's AWS credentials, found as the AWS SDKs find them:
    ``AWS_ACCESS_KEY_ID`` / ``AWS_SECRET_ACCESS_KEY`` / ``AWS_SESSION_TOKEN``
    (how Lambda gives a function its role); a web identity (``AWS_ROLE_ARN``
    with ``AWS_WEB_IDENTITY_TOKEN_FILE``: EKS IRSA) exchanged at STS; the
    container credentials endpoint (``AWS_CONTAINER_CREDENTIALS_FULL_URI`` or
    ``_RELATIVE_URI``, with ``AWS_CONTAINER_AUTHORIZATION_TOKEN`` or its
    ``_FILE``); the instance metadata service (IMDSv2)."""
    key, secret = env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")
    if key and secret:
        return AwsCredentials(key, secret, env("AWS_SESSION_TOKEN"))
    role, token_file = env("AWS_ROLE_ARN"), env("AWS_WEB_IDENTITY_TOKEN_FILE")
    if role and token_file:
        return _aws_web_identity(env, role, token_file)
    full, relative = env("AWS_CONTAINER_CREDENTIALS_FULL_URI"), env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
    if full or relative:
        token = env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        auth_file = env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
        if auth_file:
            with open(auth_file, encoding="utf-8") as f:
                token = f.read().strip()
        return _credentials_json(full or f"http://169.254.170.2{relative}", {"Authorization": token} if token else {})
    return _aws_imds()


def _credentials_json(url: str, headers: Mapping[str, str]) -> AwsCredentials:
    body = json.loads(send(url, headers=headers))
    if not isinstance(body.get("AccessKeyId"), str) or not isinstance(body.get("SecretAccessKey"), str):
        raise ServerlessError("transport", "the credentials endpoint answered no credentials")
    return AwsCredentials(body["AccessKeyId"], body["SecretAccessKey"], body.get("Token"))


def _aws_imds() -> AwsCredentials:
    base = "http://169.254.169.254/latest/"
    try:
        token = send(base + "api/token", "PUT", {"X-aws-ec2-metadata-token-ttl-seconds": "300"}).decode()
    except (ServerlessError, HttpStatusError) as e:
        raise ServerlessError(
            "transport", f"no AWS credentials in the environment, and the instance metadata service: {e}"
        ) from None
    headers = {"X-aws-ec2-metadata-token": token}
    role = send(base + "meta-data/iam/security-credentials/", headers=headers).decode().split("\n")[0].strip()
    return _credentials_json(base + "meta-data/iam/security-credentials/" + role, headers)


def _aws_web_identity(env: Environment, role: str, token_file: str) -> AwsCredentials:
    with open(token_file, encoding="utf-8") as f:
        jwt = f.read().strip()
    region = env("AWS_REGION")
    endpoint = f"https://sts.{region}.amazonaws.com/" if region else "https://sts.amazonaws.com/"
    query = urllib.parse.urlencode({
        "Action": "AssumeRoleWithWebIdentity",
        "Version": "2011-06-15",
        "RoleArn": role,
        "RoleSessionName": env("AWS_ROLE_SESSION_NAME") or "tsm-serverless",
        "WebIdentityToken": jwt,
    })
    xml = send(f"{endpoint}?{query}").decode("utf-8", "replace")

    def tag(name: str) -> Optional[str]:
        m = re.search(f"<{name}>([^<]*)</{name}>", xml)
        return m.group(1) if m else None

    key, secret = tag("AccessKeyId"), tag("SecretAccessKey")
    if not key or not secret:
        raise ServerlessError("transport", "STS answered no credentials for the web identity")
    return AwsCredentials(key, secret, tag("SessionToken"))


def _rfc3986(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.~")


def sigv4(credentials: AwsCredentials, region: str, service: str, method: str, url: str,
          headers: Mapping[str, str], payload: bytes, now: datetime) -> Dict[str, str]:
    """Signs a request as AWS Signature Version 4 does and answers every
    header to send, ``authorization`` and ``host`` included. The signed
    headers are the given ones (lower-cased), host, x-amz-date,
    x-amz-content-sha256 and, with a session token, x-amz-security-token:
    what tom_core's TomAwsV4Signer signs, so a proof made here is the one its
    verifier reads."""
    parts = urllib.parse.urlsplit(url)
    amz_date = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    signed: Dict[str, str] = {k.lower(): v for k, v in headers.items()}
    signed["host"] = parts.netloc
    signed["x-amz-date"] = amz_date
    signed["x-amz-content-sha256"] = hashlib.sha256(payload).hexdigest()
    if credentials.session_token:
        signed["x-amz-security-token"] = credentials.session_token
    names = sorted(signed)
    canonical_headers = "".join(f"{n}:{re.sub(' +', ' ', signed[n].strip())}\n" for n in names)
    pairs = sorted(
        (_rfc3986(k), _rfc3986(v)) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    )
    canonical_request = "\n".join([
        method,
        parts.path or "/",
        "&".join(f"{k}={v}" for k, v in pairs),
        canonical_headers,
        ";".join(names),
        signed["x-amz-content-sha256"],
    ])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_request.encode()).hexdigest()}"

    def mac(key: bytes, data: str) -> bytes:
        return hmac.new(key, data.encode(), hashlib.sha256).digest()

    key = mac(("AWS4" + credentials.secret_access_key).encode(), date)
    for step in (region, service, "aws4_request"):
        key = mac(key, step)
    signed["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={credentials.access_key_id}/{scope}, "
        f"SignedHeaders={';'.join(names)}, Signature={hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()}"
    )
    return signed


_STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
_STS_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"


def aws_identity_proof(credentials: AwsCredentials, server_id: str, region: str = "us-east-1",
                       now: Optional[datetime] = None, nonce: Optional[str] = None) -> str:
    """The ``aws-sts`` proof: STS GetCallerIdentity signed with SigV4 by
    ``credentials``, with the header x-tom-server-id naming ``server_id``
    and a fresh x-tom-nonce (``nonce`` for a test), as base64url (no
    padding) of ``{method, url, headers, body}``: what the gateway sends to
    STS to learn the caller's role (tom_core's TomAwsIdentityProof)."""
    endpoint = "https://sts.amazonaws.com/" if region == "us-east-1" else f"https://sts.{region}.amazonaws.com/"
    headers = sigv4(
        credentials, region, "sts", "POST", endpoint,
        {
            "content-type": _STS_CONTENT_TYPE,
            "x-tom-server-id": server_id,
            "x-tom-nonce": nonce or base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode(),
        },
        _STS_BODY.encode(), now or datetime.now(timezone.utc),
    )
    data = json.dumps({"method": "POST", "url": endpoint, "headers": headers, "body": _STS_BODY}).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


_DEFAULT_TOKEN_PATH = "/var/run/secrets/tokens/tsm"


def proof_from_environment(kind: Optional[str] = None, env: Environment = process_environment) -> Proof:
    """The proof of ``kind`` (default ``TSM_GATEWAY_PROOF``, else ``aws-sts``
    where AWS credentials, a Lambda function or a role ARN are,
    ``kubernetes`` where the projected token is, else ``gcp``):

    - ``aws-sts``: the function's role signing GetCallerIdentity for
      ``TSM_GATEWAY_AWS_REGION`` (default ``us-east-1``);
    - ``gcp``: the metadata server's identity token for the audience
      ``tsm-enroll:<binding>`` (``GCE_METADATA_HOST`` names another server);
    - ``azure``: the managed identity's token for ``api://tsm-enroll``;
    - ``kubernetes``: the projected token at ``TSM_GATEWAY_TOKEN_PATH``.
    """
    token_path = env("TSM_GATEWAY_TOKEN_PATH") or _DEFAULT_TOKEN_PATH
    chosen = kind or env("TSM_GATEWAY_PROOF")
    if not chosen:
        if env("AWS_ACCESS_KEY_ID") or env("AWS_LAMBDA_FUNCTION_NAME") or env("AWS_ROLE_ARN"):
            chosen = "aws-sts"
        elif os.path.exists(token_path):
            chosen = "kubernetes"
        else:
            chosen = "gcp"

    def proof(bound: str) -> Dict[str, object]:
        if chosen == "aws-sts":
            return {
                "kind": chosen,
                "request": aws_identity_proof(
                    aws_credentials_from_environment(env), bound, env("TSM_GATEWAY_AWS_REGION") or "us-east-1"
                ),
            }
        if chosen == "gcp":
            host = env("GCE_METADATA_HOST") or "metadata.google.internal"
            q = urllib.parse.urlencode({"audience": f"tsm-enroll:{bound}", "format": "full"})
            jwt = send(f"http://{host}/computeMetadata/v1/instance/service-accounts/default/identity?{q}",
                       headers={"Metadata-Flavor": "Google"})
            return {"kind": chosen, "jwt": jwt.decode().strip()}
        if chosen == "azure":
            return {"kind": chosen, "jwt": azure_managed_identity_token(env, "api://tsm-enroll")}
        if chosen == "kubernetes":
            with open(token_path, encoding="utf-8") as f:
                return {"kind": chosen, "jwt": f.read().strip()}
        raise ServerlessError("malformed", f"TSM_GATEWAY_PROOF is aws-sts, gcp, azure or kubernetes, not {chosen}")

    return proof


def _access_token(data: bytes, who: str) -> str:
    token = json.loads(data).get("access_token")
    if not isinstance(token, str) or not token:
        raise ServerlessError("transport", f"{who} answered no token")
    return token


def azure_managed_identity_token(env: Environment, resource: str) -> str:
    """A token for ``resource`` from the managed identity: App Service,
    Functions and Container Apps through ``IDENTITY_ENDPOINT`` /
    ``IDENTITY_HEADER``, a VM through the instance metadata endpoint;
    ``AZURE_CLIENT_ID`` picks a user-assigned identity."""
    endpoint, header = env("IDENTITY_ENDPOINT"), env("IDENTITY_HEADER")
    app_service = bool(endpoint and header)
    q = {"resource": resource, "api-version": "2019-08-01" if app_service else "2018-02-01"}
    if env("AZURE_CLIENT_ID"):
        q["client_id"] = env("AZURE_CLIENT_ID")
    base = endpoint if app_service else "http://169.254.169.254/metadata/identity/oauth2/token"
    data = send(f"{base}?{urllib.parse.urlencode(q)}",
                headers={"X-IDENTITY-HEADER": header} if app_service else {"Metadata": "true"})
    return _access_token(data, "the managed identity")


def azure_token(env: Environment, resource: str) -> str:
    """A token for ``resource``: workload identity
    (``AZURE_FEDERATED_TOKEN_FILE`` with ``AZURE_CLIENT_ID`` and
    ``AZURE_TENANT_ID``, exchanged at ``AZURE_AUTHORITY_HOST``, default
    login.microsoftonline.com) where it is set up, else the managed
    identity."""
    token_file, client_id, tenant = env("AZURE_FEDERATED_TOKEN_FILE"), env("AZURE_CLIENT_ID"), env("AZURE_TENANT_ID")
    if not (token_file and client_id and tenant):
        return azure_managed_identity_token(env, resource)
    with open(token_file, encoding="utf-8") as f:
        assertion = f.read().strip()
    authority = (env("AZURE_AUTHORITY_HOST") or "https://login.microsoftonline.com").rstrip("/")
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "scope": f"{resource}/.default",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion,
    }).encode()
    data = send(f"{authority}/{tenant}/oauth2/v2.0/token", "POST",
                {"Content-Type": "application/x-www-form-urlencoded"}, form)
    return _access_token(data, "Microsoft Entra")


def google_access_token(env: Environment) -> str:
    """The access token of the service account the workload runs as, from the metadata server."""
    host = env("GCE_METADATA_HOST") or "metadata.google.internal"
    data = send(f"http://{host}/computeMetadata/v1/instance/service-accounts/default/token",
                headers={"Metadata-Flavor": "Google"})
    return _access_token(data, "the metadata server")
