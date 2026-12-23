# Tom Secrets Client API Reference: Hardening Module

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

`package:tom_secrets_client/hardening.dart`: the process hardening of a Tom
Secrets Manager process that holds secrets. The secrets service applies it
at its start (and re-exports this library); the tsm server
(`tom_secrets_relay`) applies it before it reads its keys. Best effort,
through FFI; nothing here throws.

## Table of Contents

- [Overview](#overview)
- [Classes](#classes)
  - [TomSecretsHardeningGap](#tomsecretshardeninggap)
  - [TomSecretsServerHardening](#tomsecretsserverhardening)
- [Functions](#functions)

## Overview

Source: `lib/hardening.dart` (one library, no `src/` part).

| Measure (key) | OS | What |
| --- | --- | --- |
| `noCoreDumps` | Linux, macOS, Windows | `setrlimit(RLIMIT_CORE, 0)` read back; on Windows `SetErrorMode` |
| `notDumpable` | Linux | `prctl(PR_SET_DUMPABLE, 0)`: no debugger of the user attaches, `/proc/<pid>/` belongs to root |
| `notAttachable` | macOS | `ptrace(PT_DENY_ATTACH)` |
| `privateFiles` | Linux, macOS | `umask(077)` |
| `memoryAccessDenied` | Windows | the process DACL: nobody but SYSTEM reads or writes its memory |

`tomSecretsHardenServer` adds the server's measures: memory locked
(`mlockall` with `MCL_ONFAULT`, Linux, only with an unlimited memory-lock
limit), swap not known to be encrypted, the Yama ptrace scope.

## Classes

### TomSecretsHardeningGap

A protection a production server requires and does not have.

| Member | Description |
| --- | --- |
| `TomSecretsHardeningGap(measure, fix)` | `measure` `core_dumps` or `attach`; `fix` what to change. |
| `measure`, `fix` | The fields. |
| `toJson()` | `{kind, message}`, as in `status.hardeningWarnings`. |

### TomSecretsServerHardening

What a server's start measured beyond `tomSecretsHardenProcess`.

| Member | Description |
| --- | --- |
| `TomSecretsServerHardening({memoryLocked, memlockLimit, memoryLockSupported, unencryptedSwap, ptraceScope})` | The measurements. |
| `TomSecretsServerHardening.of(measured)` | tsm's view of what `tom_local_service` measured. |
| `memoryLocked` | Whether the memory is locked (Linux). |
| `memlockLimit` | The memory-lock limit in bytes; null: unlimited. |
| `memoryLockSupported` | Whether this OS locks memory at all (Linux only). |
| `unencryptedSwap` | The swap areas not known to be encrypted. |
| `ptraceScope` | `/proc/sys/kernel/yama/ptrace_scope`, or null. |
| `warnings` | The warnings naming each fix (`memory_lock`, `swap`), as `{kind, message}`. |

## Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsHardenProcess` | `Map<String, bool> tomSecretsHardenProcess()` | Applies this OS's measures to the running process; answers what each achieved. |
| `tomSecretsHardeningGaps` | `List<TomSecretsHardeningGap> tomSecretsHardeningGaps(Map<String, bool> hardening, {required String os, int? ptraceScope})` | The protections a production server requires that `hardening` lacks: core dumps off, no attaching. |
| `tomSecretsHardenServer` | `TomSecretsServerHardening tomSecretsHardenServer()` | Locks the memory where allowed, reads the ptrace scope, checks swap. |
| `tomSecretsUnencryptedSwapIn` | `List<String> tomSecretsUnencryptedSwapIn(String text, {required bool Function(String area, String type) encrypted})` | The swap areas of a `/proc/swaps` text not encrypted (zram always is). |
| `tomSecretsAllowPeerQuery` | `bool tomSecretsAllowPeerQuery(String userSid, String serviceSid)` | Windows system install: lets the user query who the service's process runs as, nothing more. |
| `tomSecretsEnableDebugPrivilege` | `bool tomSecretsEnableDebugPrivilege()` | Windows system install: enables SeDebugPrivilege in the service's token. |
| `tomSecretsOwnerOnly` | `void tomSecretsOwnerOnly(List<String> paths)` | Makes socket files the user's alone (0600). |
