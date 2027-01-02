/* Smoke test: require the package (no path) and round-trip across the boundary. */
const c = require('..');

let pass = 0, fail = 0;
const ck = (label, ok) => { console.log(`  ${ok ? 'ok' : 'FAIL'} ${label}`); ok ? pass++ : fail++; };

c.init();
ck('version is MAJOR.MINOR.PATCH', /^\d+\.\d+\.\d+$/.test(c.version()));
{
  const [major, minor] = c.version().split('.').map(Number);
  ck('abiVersion matches the version', c.abiVersion() === ((major << 16) | minor));
  const f = c.features();
  ck('features include classic', f.includes('classic'));
  ck('features exclude test hooks', !f.includes('testHooks'));
  ck('feature bits agree with the names', f.every((k) => ((c.featureBits() & c.EngineFeature[k]) >>> 0) !== 0));
  ck('P-256 feature agrees with p256Available', f.includes('p256') === c.p256Available());
  ck('libraryPath names the engine in use', require('node:fs').existsSync(c.libraryPath()));
}
ck('SHA-256("abc") KAT',
   c.sha256(Buffer.from('abc')).toString('hex') ===
   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

ck('true random reports whether it is available', typeof c.trueRandomAvailable() === 'boolean');
let quiet = null;
let draws = null;
if (c.trueRandomAvailable()) { try { draws = [c.trueRandomBytes(32), c.rng.trueBytes(48)]; } catch (e) { quiet = e; } }
if (quiet) ck('a machine with too little noise is refused and told why', /is not usable|failed its health tests/.test(quiet.message));
if (draws) {
  const [a, b] = draws;
  ck('true random returns the length asked for', a.length === 32 && b.length === 48);
  ck('two true random draws differ', !a.equals(b.subarray(0, 32)));
}
if (c.trueRandomAvailable()) {
  let refused = false;
  try { c.trueRandomBytes(0); } catch (e) { refused = true; }
  ck('true random refuses an empty request', refused);
}

const msg = Buffer.from('secret payload');
const sk = c.symKeygen();
ck('XChaCha20 round-trip', c.xchacha20Decrypt(c.xchacha20Encrypt(msg, sk), sk).equals(msg));

const hk = c.hybridKemKeygen();
const { ciphertext, sharedSecret } = c.hybridKemEncapsulate(hk.publicKey);
ck('Hybrid X25519+ML-KEM-768 round-trip',
   c.hybridKemDecapsulate(ciphertext, hk.secretKey).equals(sharedSecret) && sharedSecret.length === 32);

const factor = c.randomBytes(32);
const kr = c.keyringCreate();
c.keyringAddDeviceSlot(kr, factor);
c.keyringAddPassphraseSlot(kr, 'cross-device pass', 0);
const blob = c.keyringSerialise(kr);
const kr2 = c.keyringDeserialise(blob);
ck('Keyring device==passphrase master',
   c.keyringUnlockWithDevice(kr2, factor).equals(c.keyringUnlockWithPassphrase(kr2, 'cross-device pass')));
c.keyringFree(kr); c.keyringFree(kr2);

console.log(`\ncipherbird npm smoke: ${fail === 0 ? 'OK' : 'FAILED'} (${pass} passed, ${fail} failed)`);
process.exit(fail === 0 ? 0 : 1);
