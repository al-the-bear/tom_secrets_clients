# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Tom Secrets Manager secrets for serverless functions (protocol.md 6.30):
the network gateway (L-B) and KMS-sealed deploy bundles (L-C).

    import tsm_serverless

    gateway = tsm_serverless.GatewayClient.from_environment()
    token = gateway.get("team/Api/Token").text

    bundle = tsm_serverless.Bundle.open_file("secrets.tsmb")
    password = bundle.value("team/Db/Main").text

Every failure is a :class:`ServerlessError` with a ``kind`` (and for a
refused session a ``reason``). The signatures are checked with pyca
``cryptography`` (ML-DSA-65, Ed25519, AES-GCM).
"""

from ._core import (
    ApproverKey,
    ServerlessError,
    Value,
    canonical_json,
    parse_approver_keys,
    signed_by_approver,
    signed_bytes,
    verify_composite,
)
from ._version import __version__
from .bundle import BUNDLE_FORMAT, Bundle, BundleHeader, KmsUnwrapper, Unwrapper, read_bundle_header, unframe_azure
from .gateway import DEFAULT_RETRY_WINDOW, GatewayClient, Ref
from .identity import (
    AwsCredentials,
    Environment,
    Proof,
    aws_credentials_from_environment,
    aws_identity_proof,
    environment_of,
    process_environment,
    proof_from_environment,
    sigv4,
)
from .session import GATEWAY_CONTEXT, SESSION_LIFETIME_SECONDS, Session, binding, check_session, session_bytes

__all__ = [
    "ApproverKey",
    "AwsCredentials",
    "BUNDLE_FORMAT",
    "Bundle",
    "DEFAULT_RETRY_WINDOW",
    "BundleHeader",
    "Environment",
    "GATEWAY_CONTEXT",
    "GatewayClient",
    "KmsUnwrapper",
    "Proof",
    "Ref",
    "SESSION_LIFETIME_SECONDS",
    "ServerlessError",
    "Session",
    "Unwrapper",
    "Value",
    "__version__",
    "aws_credentials_from_environment",
    "aws_identity_proof",
    "binding",
    "canonical_json",
    "check_session",
    "environment_of",
    "parse_approver_keys",
    "process_environment",
    "proof_from_environment",
    "read_bundle_header",
    "session_bytes",
    "signed_by_approver",
    "signed_bytes",
    "sigv4",
    "unframe_azure",
    "verify_composite",
]
