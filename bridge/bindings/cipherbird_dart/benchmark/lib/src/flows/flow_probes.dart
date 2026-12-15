import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/flows/cipherbird_flow_stack.dart';
import 'package:cipherbird_benchmark/src/flows/cryptography_flow_stack.dart';
import 'package:cipherbird_benchmark/src/flows/flow_stack.dart';
import 'package:cipherbird_benchmark/src/flows/flows.dart';
import 'package:cipherbird_benchmark/src/flows/pointycastle_flow_stack.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';

const int _leavesLength = 64 * 1024;
const _zeroRoot =
    '6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220';

/// The flow-* probes of every library that can run them. Each tree root is
/// checked against the known one first.
Future<List<Probe>> flowProbes(CipherBird lib) async {
  final stacks = <FlowStack>[
    CipherBirdFlowStack(lib),
    await CryptographyFlowStack.create(),
    PointyCastleFlowStack(),
  ];
  return [for (final stack in stacks) ..._probes(Flows(stack))];
}

List<Probe> _probes(Flows flows) {
  final lib = flows.stack.lib;
  final zeroRoot = flows.merkleRoot(Uint8List(_leavesLength));
  ensureHex(zeroRoot, _zeroRoot, '$lib flow merkle root');
  final message = freshBytes(1024);
  final token = freshBytes(256);
  final file = freshBytes(1 << 20);
  final data = freshBytes(16 << 20);
  final leaves = freshBytes(_leavesLength);
  final all = [
    asyncProbe(
      lib,
      'flow-signed-message',
      message.length,
      () => flows.signedMessage(message),
    ),
    asyncProbe(
      lib,
      'flow-pq-message',
      message.length,
      () => flows.pqMessage(message),
    ),
    asyncProbe(lib, 'flow-token-es256', token.length, () => flows.token(token)),
    asyncProbe(
      lib,
      'flow-password-file',
      file.length,
      () => flows.passwordFile(file),
    ),
    asyncProbe(
      lib,
      'flow-encrypted-backup',
      data.length,
      () => flows.backup(data),
    ),
    syncProbe(
      lib,
      'flow-merkle-tree',
      leaves.length,
      () => flows.merkleRoot(leaves),
    ),
  ];
  return [
    for (final probe in all)
      if (!flows.stack.missing.contains(probe.op)) probe,
  ];
}
