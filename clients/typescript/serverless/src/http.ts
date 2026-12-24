// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { ServerlessError } from './errors.js';

/** The environment as a lookup. */
export type Environment = (name: string) => string | undefined;

/** The process's environment. */
export const processEnvironment: Environment = (name) => {
  const v = process.env[name];
  return v === '' ? undefined : v;
};

/** An environment from a plain object. */
export function environmentOf(values: Record<string, string | undefined>): Environment {
  return (name) => {
    const v = values[name];
    return v === '' ? undefined : v;
  };
}

/** An HTTP request's failure: the status and the body's start. */
export class HttpStatusError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
    url: string,
  ) {
    super(`${url} answered ${status}: ${body.slice(0, 300)}`);
  }
}

/**
 * Sends a request with `fetch` and answers the body of a 2xx answer;
 * throws {@link HttpStatusError} for another status and a
 * {@link ServerlessError} (`transport`) when nothing answers.
 */
export async function send(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array },
  timeoutMs = 10_000,
): Promise<string> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: init.method ?? 'GET',
      headers: init.headers,
      body: init.body,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new ServerlessError('transport', `${init.method ?? 'GET'} ${redact(url)}: ${(e as Error).message}`);
  }
  const text = await response.text();
  if (response.status < 200 || response.status > 299) throw new HttpStatusError(response.status, text, redact(url));
  return text;
}

function redact(url: string): string {
  const q = url.indexOf('?');
  return q < 0 ? url : `${url.slice(0, q)}?…`;
}
