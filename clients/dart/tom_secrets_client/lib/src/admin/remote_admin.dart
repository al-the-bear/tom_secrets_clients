// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Remote admin (protocol.md 6.9): a standalone service listens on the
/// device setting `remoteAdmin` for the manager apps paired with it, which
/// administer it over the admin link. These are the pieces `tsm` and the
/// app share without the link's cryptography.
library;

import 'dart:io';

/// The device setting naming where the service listens for remote admins.
const String tomSecretsRemoteAdminSetting = 'remoteAdmin';

/// How long a remote-admin pairing window (`remote.pair`) stays open.
const Duration tomSecretsRemoteAdminPairWindow = Duration(minutes: 5);

/// Why [text] cannot be the device setting `remoteAdmin`, or null:
/// `host:port`, an IPv6 address in brackets (`[fd00::1]:47740`), a port
/// 1–65535 (with [anyPort] also 0, the system picks one). Every interface
/// (`0.0.0.0`, `[::]`) is taken only as written: nothing defaults to it.
String? tomSecretsRemoteAdminProblem(String text, {bool anyPort = false}) {
  final parsed = tomSecretsSplitAddress(text);
  if (parsed == null ||
      parsed.port < (anyPort ? 0 : 1) ||
      parsed.port > 65535) {
    return 'remoteAdmin is <address>:<port>, not $text';
  }
  return null;
}

/// [text] (`host:port`, `[ipv6]:port`) as its host and port, or null.
({String host, int port})? tomSecretsSplitAddress(String text) {
  final at = text.lastIndexOf(':');
  if (at <= 0) return null;
  final portText = text.substring(at + 1);
  final port = portText.length > 5 ? null : int.tryParse(portText);
  if (port == null) return null;
  var host = text.substring(0, at);
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
    if (InternetAddress.tryParse(host)?.type != InternetAddressType.IPv6) {
      return null;
    }
  } else if (!RegExp(r'^[A-Za-z0-9.-]+$').hasMatch(host)) {
    return null;
  }
  return (host: host, port: port);
}
