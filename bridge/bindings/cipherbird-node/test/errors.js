/*
 * C ABI v4 errors through the Node binding: the engine's status reaches the
 * caller as CipherBirdError.status with its name and the engine's message,
 * checks keep answering booleans, the token and zstd errors keep their 1.x
 * shape with the status added, and the async worker reads the message in the
 * same job as the call.
 *
 * CIPHERBIRD_LIBRARY=<path> node test/errors.js
 */
'use strict';
const assert = require('node:assert');
const c = require('..');

const { Status, CipherBirdError } = c;
let pass = 0;
const tests = [];
const ok = (label, f) => tests.push([label, f]);
const B = (s) => Buffer.from(s);

const isAscii = (s) => /^[\x20-\x7e]*$/.test(s);
function expectStatus(f, status) {
  let caught = null;
  try { f(); } catch (e) { caught = e; }
  assert.ok(caught, `expected a throw with ${c.statusName(status)}`);
  assert.ok(caught instanceof CipherBirdError, `not a CipherBirdError: ${caught && caught.stack}`);
  assert.strictEqual(caught.status, status, `${caught.statusName}: ${caught.message}`);
  assert.strictEqual(caught.statusName, c.statusName(status));
  assert.ok(caught.message.length > 0 && isAscii(caught.message), caught.message);
  return caught;
}

ok('the engine speaks C ABI 4', () => {
  assert.strictEqual(c.ABI_MAJOR, 4);
  assert.strictEqual(c.abiVersion() >>> 16, 4);
  assert.strictEqual(c.abiVersion(), 0x40000 | (c.abiVersion() & 0xffff));
  assert.match(c.version(), /^4\./);
});

ok('status codes and names match the engine', () => {
  const names = ['OK', 'E_ARGUMENT', 'E_VERIFY', 'E_FORMAT', 'E_UNAVAILABLE', 'E_NOMEM', 'E_BUFFER',
    'E_STATE', 'E_IO', 'E_LIMIT', 'E_FAILED', 'E_INTERNAL'];
  assert.deepStrictEqual(Object.values(Status), names.map((_, i) => i));
  names.forEach((n, i) => {
    assert.strictEqual(c.statusName(i), `CIPHERBIRD_${n}`);
    assert.strictEqual(c._fn.statusName(i), `CIPHERBIRD_${n}`);
  });
});

ok('a wrong-length key raises E_ARGUMENT', () => {
  const e = expectStatus(() => c.xchacha20Encrypt(B('m'), Buffer.alloc(31)), Status.argument);
  assert.strictEqual(e.name, 'CipherBirdError');
  assert.ok(e instanceof Error);
  expectStatus(() => c.vaultCreate(Buffer.alloc(32), 99), Status.argument);
});

ok('a tampered AEAD ciphertext raises E_VERIFY', () => {
  const key = c.symKeygen();
  const ct = c.xchacha20Encrypt(B('wire 100 EUR'), key, B('aad'));
  assert.strictEqual(c.xchacha20Decrypt(ct, key, B('aad')).toString(), 'wire 100 EUR');
  const bad = Buffer.from(ct); bad[bad.length - 1] ^= 1;
  expectStatus(() => c.xchacha20Decrypt(bad, key, B('aad')), Status.verify);
  expectStatus(() => c.xchacha20Decrypt(ct, key, B('other')), Status.verify);
  expectStatus(() => c.committingDecrypt(bad, key), Status.verify);
});

ok('a corrupted signature verifies false, a bad key length too', () => {
  const kp = c.ed25519Keygen();
  const sig = c.ed25519Sign(B('m'), kp.secretKey);
  assert.strictEqual(c.ed25519Verify(B('m'), sig, kp.publicKey), true);
  const bad = Buffer.from(sig); bad[0] ^= 0x80;
  assert.strictEqual(c.ed25519Verify(B('m'), bad, kp.publicKey), false);
  assert.strictEqual(c.ed25519Verify(B('m'), sig, kp.publicKey.subarray(1)), false);
  assert.strictEqual(c.secureEqual(B('abc'), B('abd')), false);
  assert.strictEqual(c.secureEqual(B('abc'), B('abc')), true);
  const h = c.hybridSigKeygen();
  const hs = c.hybridSigSign(B('m'), h.secretKey);
  const hbad = Buffer.from(hs); hbad[10] ^= 1;
  assert.strictEqual(c.hybridSigVerify(B('m'), hbad, h.publicKey), false);
});

ok('an unknown token format raises E_ARGUMENT with the 1.x message', () => {
  const e = expectStatus(() => c.tokenIssue('v9.local', Buffer.alloc(32), B('m')), Status.argument);
  assert.match(e.message, /unknown token format v9\.local/);
  const r = expectStatus(() => c.pasetoV4LocalEncrypt(Buffer.alloc(31), B('m')), Status.argument);
  assert.ok(r instanceof RangeError);
  const key = Buffer.alloc(32, 7);
  const tok = c.pasetoV4LocalEncrypt(key, B('m'));
  const inv = expectStatus(() => c.pasetoV4LocalDecrypt(tok, Buffer.alloc(32, 8)), Status.verify);
  assert.match(inv.message, /invalid PASETO/);
});

ok('a handle in the wrong state raises E_STATE', () => {
  const a = c.x25519Keygen();
  const n = c.noise(true, a.publicKey, a.secretKey);
  try { expectStatus(() => n.split(), Status.state); } finally { n.close(); }
  const h = c.blake3Hasher();
  h.finalize();
  try { expectStatus(() => h.update(B('late')), Status.state); } finally { h.close(); }
});

ok('a malformed input raises E_FORMAT and a zstd refusal keeps its name', () => {
  expectStatus(() => c.packetDeserialise(B('nope')), Status.format);
  const z = expectStatus(() => c.zstdDecompress(B('not zstd at all'), 64), Status.format);
  assert.ok(z instanceof c.ZstdError);
  assert.strictEqual(z.refusal, 'malformed');
  assert.strictEqual(z.code, c.ZstdRefusal.malformed);
});

ok('sentinel answers stay: suite of a non-envelope, a bad slot index', () => {
  assert.strictEqual(c.suite2SuiteOf(B('nope')), 0);
  const kr = c.keyringCreate();
  try {
    assert.strictEqual(c.keyringSlotType(kr, 3), -1);
    assert.strictEqual(c.keyringRemoveSlot(kr, 3), false);
    expectStatus(() => c.keyringHardwareSlot(kr, 0), Status.argument);
  } finally { c.keyringFree(kr); }
});

ok('a feature outside the profile raises E_UNAVAILABLE', () => {
  if (c.fipsAvailable()) return;
  expectStatus(() => c.fipsDigest(c.FipsHash.Sha256, B('x')), Status.unavailable);
  assert.strictEqual(c.fipsStatus().loaded, false);
});

async function asyncChecks() {
  const key = c.symKeygen();
  const ct = c.xchacha20Encrypt(B('async'), key);
  const bad = Buffer.from(ct); bad[bad.length - 1] ^= 1;
  await assert.rejects(c.async.xchacha20Decrypt(bad, key), (e) => {
    assert.ok(e instanceof CipherBirdError);
    assert.strictEqual(e.status, Status.verify);
    assert.strictEqual(e.statusName, 'CIPHERBIRD_E_VERIFY');
    assert.ok(e.message.length > 0);
    return true;
  });
  await assert.rejects(c.async.tokenIssue('v9.local', Buffer.alloc(32), B('m')), (e) => {
    assert.ok(e instanceof CipherBirdError);
    assert.strictEqual(e.status, Status.argument);
    assert.match(e.message, /unknown token format/);
    return true;
  });
  await assert.rejects(c.async.pasetoV4LocalEncrypt(Buffer.alloc(31), B('m')), RangeError);
  const jobs = [];
  for (let i = 0; i < 40; i++) {
    jobs.push(i % 2
      ? c.async.xchacha20Decrypt(bad, key).then(() => 'ok', (e) => e.statusName)
      : c.async.xchacha20Encrypt(B('m'), Buffer.alloc(i % 4 ? 31 : 32)).then(() => 'ok', (e) => e.statusName));
    if (i % 3 === 0) assert.throws(() => c.ed25519KeygenFromSeed(Buffer.alloc(5)), CipherBirdError);
  }
  const got = await Promise.all(jobs);
  got.forEach((g, i) => {
    const want = i % 2 ? 'CIPHERBIRD_E_VERIFY' : (i % 4 ? 'CIPHERBIRD_E_ARGUMENT' : 'ok');
    assert.strictEqual(g, want, `job ${i}`);
  });
  await c.async.close();
}

(async () => {
  for (const [label, f] of tests) { f(); pass++; console.log(`  ok  ${label}`); }
  await asyncChecks(); pass++; console.log('  ok  async errors carry the status of their own call');
  console.log(`\ncipherbird errors: OK (${pass} passed)`);
})().catch((e) => { console.error(e); process.exit(1); });
