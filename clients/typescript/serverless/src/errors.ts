// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/**
 * A failure of a gateway call or a bundle. `kind` is the protocol's error
 * kind (`denied`, `unavailable`, `rate_limited`, `malformed`, `not_found`,
 * ...) or one of this package's: `session` (the gateway's session was
 * refused by the function's check; `reason` says why: `format`, `group`,
 * `member`, `signature`, `tls`, `expired`), `transport`, and for bundles
 * `format`, `expired`, `kms`, `sealed`, `missing`, `invalid`.
 */
export class ServerlessError extends Error {
  constructor(
    readonly kind: string,
    message: string,
    readonly reason?: string,
  ) {
    super(reason ? `${kind} (${reason}): ${message}` : `${kind}: ${message}`);
    this.name = 'ServerlessError';
  }
}
