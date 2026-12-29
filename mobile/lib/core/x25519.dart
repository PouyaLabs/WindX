/// X25519 (RFC 7748), only to make this phone's WireGuard key pair once.
library;

import 'dart:math';
import 'dart:typed_data';

final _p = (BigInt.one << 255) - BigInt.from(19);

BigInt _decode(List<int> bytes) {
  var n = BigInt.zero;
  for (var i = 31; i >= 0; i--) {
    n = (n << 8) | BigInt.from(bytes[i]);
  }
  return n;
}

Uint8List _encode(BigInt n) =>
    Uint8List.fromList([for (var i = 0; i < 32; i++) ((n >> (8 * i)) & BigInt.from(255)).toInt()]);

Uint8List _clamp(List<int> key) => Uint8List.fromList(key)
  ..[0] &= 248
  ..[31] = (key[31] & 127) | 64;

Uint8List x25519(List<int> privateKey, List<int> point) {
  final k = _decode(_clamp(privateKey));
  final x1 = _decode(Uint8List.fromList(point)..[31] &= 127) % _p;
  var x2 = BigInt.one, z2 = BigInt.zero, x3 = x1, z3 = BigInt.one;
  var swap = false;
  for (var t = 254; t >= 0; t--) {
    final bit = (k >> t) & BigInt.one == BigInt.one;
    if (swap != bit) {
      (x2, x3) = (x3, x2);
      (z2, z3) = (z3, z2);
    }
    swap = bit;
    final a = (x2 + z2) % _p, b = (x2 - z2) % _p;
    final aa = (a * a) % _p, bb = (b * b) % _p, e = (aa - bb) % _p;
    final c = (x3 + z3) % _p, d = (x3 - z3) % _p;
    final da = (d * a) % _p, cb = (c * b) % _p;
    x3 = ((da + cb) * (da + cb)) % _p;
    z3 = (x1 * (da - cb) * (da - cb)) % _p;
    x2 = (aa * bb) % _p;
    z2 = (e * (aa + BigInt.from(121665) * e)) % _p;
  }
  if (swap) {
    x2 = x3;
    z2 = z3;
  }
  return _encode((x2 * z2.modPow(_p - BigInt.two, _p)) % _p);
}

Uint8List publicKey(List<int> privateKey) => x25519(privateKey, [9, ...List.filled(31, 0)]);

Uint8List newPrivateKey() {
  final random = Random.secure();
  return _clamp(List.generate(32, (_) => random.nextInt(256)));
}
