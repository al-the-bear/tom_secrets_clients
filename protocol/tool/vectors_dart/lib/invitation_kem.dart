// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The ML-KEM-768 part of an invitation's redemption (protocol.md 6.19
/// step 4), from fixed seeds: the device's encapsulation key, the server's
/// ciphertext and the shared secret. gen_vectors.py reads it and writes
/// vectors/invitations.json, which adds the SPAKE2 part it computes itself.
library;

import 'dart:convert';

// ignore: implementation_imports
import 'package:tom_pqc/src/pqc_backend.dart' show pqcBackend;
import 'package:tom_pqc/tom_pqc.dart';

import 'generate.dart' show derive;

/// The KEM inputs and outputs of the redemption vector.
Map<String, Object?> invitationKemVectors() {
  final seed = derive('invite device ml-kem', 64);
  final coins = derive('invite server encapsulation coins');
  final pair = MlKem768.keyPairFromSeed(SecretBytes.fromBytes(seed));
  final sent = pqcBackend.mlKem768Encapsulate(pair.publicKey, coins: coins);
  final secret = sent.sharedSecret.extractBytes();
  final received = MlKem768.decapsulate(sent.ciphertext, pair.secretKey);
  final back = received.extractBytes();
  if (base64.encode(back) != base64.encode(secret)) {
    throw StateError('vector expectation failed: the KEM secrets differ');
  }
  final out = {
    'note':
        'The ML-KEM-768 exchange of an invitation redemption (protocol.md '
        '6.19 step 4) from fixed seeds; vectors/invitations.json uses it.',
    'mlKemSeed': base64.encode(seed),
    'encapsulationCoins': base64.encode(coins),
    'encapsulationKey': base64.encode(pair.publicKey),
    'ciphertext': base64.encode(sent.ciphertext),
    'sharedSecret': base64.encode(secret),
  };
  sent.sharedSecret.dispose();
  received.dispose();
  pair.dispose();
  return out;
}
