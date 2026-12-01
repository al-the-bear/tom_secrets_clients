// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The bytes an admin connection runs over (protocol.md 2, 6.7): a socket
/// of the admin endpoint, or the standard input and output of an in-app
/// service, which the app started and nothing else reaches.
library;

import 'dart:async';
import 'dart:io';

/// A two-way byte stream an admin connection reads and writes frames on.
abstract interface class TomSecretsByteChannel {
  /// The bytes the other side sends, until it ends.
  Stream<List<int>> get input;

  /// Queues [bytes] to the other side.
  void add(List<int> bytes);

  /// Completes once the bytes queued so far are handed to the OS.
  Future<void> flush();

  /// Ends the channel at once.
  void destroy();
}

/// A socket as a byte channel.
final class TomSecretsSocketByteChannel implements TomSecretsByteChannel {
  /// The channel over [socket].
  TomSecretsSocketByteChannel(this.socket);

  /// The socket.
  final Socket socket;

  @override
  Stream<List<int>> get input => socket;

  @override
  void add(List<int> bytes) => socket.add(bytes);

  @override
  Future<void> flush() => socket.flush();

  @override
  void destroy() => socket.destroy();
}

/// A stream in and a sink out as a byte channel: a child process's
/// standard output and input (the app's side of an in-app service), or the
/// service's own standard input and output.
final class TomSecretsStreamByteChannel implements TomSecretsByteChannel {
  /// Reads [input], writes [output]; [onDestroy] is called once when the
  /// channel is ended from this side (e.g. the child process killed).
  TomSecretsStreamByteChannel(this.input, this.output, {this.onDestroy});

  @override
  final Stream<List<int>> input;

  /// Where the bytes go.
  final IOSink output;

  /// Called by [destroy].
  final void Function()? onDestroy;

  bool _destroyed = false;

  @override
  void add(List<int> bytes) {
    if (!_destroyed) output.add(bytes);
  }

  @override
  Future<void> flush() async {
    if (!_destroyed) await output.flush();
  }

  @override
  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    unawaited(output.close().catchError((Object _) {}));
    onDestroy?.call();
  }
}
