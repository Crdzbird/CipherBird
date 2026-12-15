/*
 * cipherbird_zstd_decompress through the Node binding: every vector of
 * tests/vectors/zstd (frames from the reference zstd tool, crafted refusals
 * with two decompression bombs, the zstd chunks of ojo's cipherpack golden
 * files), when the repository checkout is present.
 *
 * CIPHERBIRD_LIBRARY=<path> node test/zstd.js
 */
'use strict';
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const c = require('..');

const file = path.join(__dirname, '..', '..', '..', '..', 'tests', 'vectors', 'zstd', 'vectors.json');
if (!fs.existsSync(file)) {
  console.log('  zstd vectors not present, skipped');
  process.exit(0);
}
const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
const names = Object.fromEntries(Object.entries(doc.codes).map(([k, v]) => [v, k]));
/* The C ABI v4 status behind each refusal of the 1.x code table. */
const statusOf = {
  argument: c.Status.argument, malformed: c.Status.format, no_content_size: c.Status.format,
  trailing_data: c.Status.format, frame_count: c.Status.format, too_large: c.Status.limit,
  dictionary: c.Status.unavailable, internal: c.Status.nomem,
};
assert.ok(doc.vectors.length >= 40);
for (const v of doc.vectors) {
  let got = 'ok';
  try {
    const out = c.zstdDecompress(Buffer.from(v.frame, 'hex'), v.max_output, {
      oneFrame: (v.flags & 1) !== 0, requireContentSize: (v.flags & 2) !== 0,
    });
    assert.strictEqual(out.length, v.output_len, v.name);
    assert.strictEqual(crypto.createHash('sha256').update(out).digest('hex'), v.output_sha256, v.name);
  } catch (e) {
    if (!(e instanceof c.ZstdError)) throw e;
    got = names[e.code];
    assert.ok(e instanceof c.CipherBirdError, v.name);
    assert.strictEqual(e.status, statusOf[got], v.name);
  }
  assert.strictEqual(got, v.result, v.name);
}
assert.throws(() => c.zstdDecompress(Buffer.alloc(0), -1), RangeError);
console.log(`  ok  ${doc.vectors.length} zstd vectors`);
