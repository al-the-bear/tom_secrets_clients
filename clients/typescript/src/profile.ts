// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/**
 * [D] Environment profiles as a client sees them (protocol.md 5.9): the plan
 * `profile.resolve` answers (never a value) and a profile loaded with its
 * values.
 */

import { SecretsError } from './errors';
import type { SecretResult } from './value';

/** How a variable of a profile reaches the command. */
export type EnvDelivery = 'env' | 'file' | 'pipe';

/** One variable of a plan: never a value. */
export interface EnvVariable {
  /** The environment variable's name. */
  readonly name: string;
  /** The reference its value is read from. */
  readonly reference: string;
  /** How it reaches the command. */
  readonly delivery: EnvDelivery;
  /** The profile that names it (the profile itself or an include). */
  readonly profile: string;
  /** The dimension values of the overlay its reference resolved to. */
  readonly bound: Readonly<Record<string, string>>;
}

/** The plan of a profile under its dimensions (`profile.plan`). */
export interface EnvPlan {
  /** The profile's reference as resolved. */
  readonly profile: string;
  /** The dimensions every variable is read under (given and defaults). */
  readonly dimensions: Readonly<Record<string, string>>;
  /** The profile's description. */
  readonly description: string;
  /** The variables, the includes' first. */
  readonly variables: readonly EnvVariable[];
  /** SHA-256 of the plan (protocol.md 5.9): what a `tsm-env` grant names. */
  readonly digest: string;
}

function strings(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v === 'string') out[k] = v;
    }
  }
  return out;
}

const deliveries: readonly string[] = ['env', 'file', 'pipe'];

/** A plan read from a `profile.plan` message. */
export function planFromMessage(m: Record<string, unknown>): EnvPlan {
  const variables = Array.isArray(m['variables']) ? m['variables'] : [];
  return Object.freeze({
    profile: String(m['profile'] ?? ''),
    dimensions: Object.freeze(strings(m['dimensions'])),
    description: typeof m['description'] === 'string' ? m['description'] : '',
    digest: String(m['digest'] ?? ''),
    variables: Object.freeze(
      variables.map((v: unknown) => {
        const x = (v ?? {}) as Record<string, unknown>;
        const delivery = deliveries.includes(x['delivery'] as string)
          ? (x['delivery'] as EnvDelivery)
          : 'env';
        return Object.freeze({
          name: String(x['name'] ?? ''),
          reference: String(x['reference'] ?? ''),
          delivery,
          profile: String(x['profile'] ?? ''),
          bound: Object.freeze(strings(x['bound'])),
        });
      }),
    ),
  });
}

/** The `profile` member of a `getMany` reading [plan]'s values. */
export function planRequest(plan: EnvPlan): Record<string, unknown> {
  return { ref: plan.profile, dims: { ...plan.dimensions }, digest: plan.digest };
}

/**
 * A profile loaded with its values: one `results` entry per variable of
 * `plan`, in its order. `dispose` overwrites the values.
 */
export class LoadedProfile {
  /** The plan the values were read for. */
  readonly plan: EnvPlan;
  /** The values (or errors), one per variable. */
  readonly results: readonly SecretResult[];

  constructor(plan: EnvPlan, results: readonly SecretResult[]) {
    this.plan = plan;
    this.results = results;
  }

  /** The first error, or undefined when every variable has its value. */
  get firstError(): SecretsError | undefined {
    return this.results.find((r) => r.error !== undefined)?.error;
  }

  /**
   * The text values of the variables delivered by `env`, by name: the
   * environment to add to a child process (`{ ...process.env, ...env }`).
   * Throws the first error, or a `malformed` `SecretsError` for a binary
   * value.
   */
  environment(): Record<string, string> {
    const env: Record<string, string> = {};
    this.plan.variables.forEach((v, i) => {
      if (v.delivery !== 'env') return;
      const r = this.results[i];
      if (r === undefined || r.error !== undefined) {
        throw r?.error ?? new SecretsError('malformed', `${v.name} has no value`);
      }
      if (r.value.encoding === 'base64') {
        throw new SecretsError('malformed', `${v.name} is binary and cannot be an environment variable`);
      }
      env[v.name] = r.value.text;
    });
    return env;
  }

  /** Overwrites every value. */
  dispose(): void {
    for (const r of this.results) r.value?.dispose();
  }
}
