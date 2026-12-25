// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/**
 * A value read through the gateway or from a bundle: its bytes, whether it
 * is text, and the entry's version (`<modified> <revision>`). Printing it,
 * inspecting it or turning it into JSON never shows the value.
 */
export class ServerlessValue {
  readonly #bytes: Buffer;

  constructor(
    bytes: Uint8Array,
    readonly isText: boolean,
    readonly version: string,
  ) {
    this.#bytes = Buffer.from(bytes);
  }

  /** The value as text (a binary value as its bytes read as UTF-8). */
  text(): string {
    return this.#bytes.toString('utf8');
  }

  /** A copy of the value's bytes. */
  bytes(): Buffer {
    return Buffer.from(this.#bytes);
  }

  /** Overwrites the value's bytes; the value is empty afterwards. */
  dispose(): void {
    this.#bytes.fill(0);
  }

  toString(): string {
    return `ServerlessValue(@${this.version})`;
  }

  toJSON(): string {
    return this.toString();
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }
}
