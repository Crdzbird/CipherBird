/**
 * The Node.js harness: checks every library, then times every case and
 * writes one JSON line per result (bench/README.md "The record").
 *
 *     node bench.js [--quick] <output.jsonl>
 */
import { writeFileSync } from 'node:fs';
import { lastOutput, measure, plan } from './lib/measure.js';
import cipherbirdAsync from './suites/cipherbird-async.js';
import cipherbird from './suites/cipherbird.js';
import flowsCipherbird from './suites/flows-cipherbird.js';
import flowsNoble from './suites/flows-noble.js';
import flowsNodeCrypto from './suites/flows-node-crypto.js';
import hashWasm from './suites/hash-wasm.js';
import nobleCiphers from './suites/noble-ciphers.js';
import nobleCurves from './suites/noble-curves.js';
import nobleHashes from './suites/noble-hashes.js';
import noblePostQuantum from './suites/noble-post-quantum.js';
import nodeCrypto from './suites/node-crypto.js';
import sodium from './suites/sodium.js';

const LOADERS = [
  cipherbird, cipherbirdAsync, nodeCrypto, nobleHashes, nobleCiphers, nobleCurves, noblePostQuantum, sodium, hashWasm,
  flowsCipherbird, flowsNodeCrypto, flowsNoble,
];

function toRecord(suite, c, { iters, nsPerOp }) {
  return {
    harness: 'node',
    lang: 'node',
    lib: suite.lib,
    lib_version: suite.version,
    op: c.op,
    size: c.size,
    iters,
    ns_per_op: Number(nsPerOp.toFixed(1)),
    mb_per_s: c.size ? Number((c.size / nsPerOp * 1000).toFixed(1)) : null,
    notes: [suite.notes, c.notes].filter(Boolean).join('; '),
  };
}

async function main() {
  const quick = process.argv.includes('--quick');
  const out = process.argv.slice(2).find((a) => !a.startsWith('--'));
  if (!out) throw new Error('usage: node bench.js [--quick] <output.jsonl>');
  const suites = [];
  for (const load of LOADERS) {
    const suite = await load();
    await suite.check();
    process.stderr.write(`checked ${suite.lib} ${suite.version}\n`);
    suites.push(suite);
  }
  const p = plan(quick);
  const lines = [];
  for (const suite of suites) {
    for (const c of suite.cases()) {
      const result = await measure(c.run, c.async === true, p);
      const record = toRecord(suite, c, result);
      process.stderr.write(`${record.lib} ${record.op} ${record.size}: ${record.ns_per_op} ns\n`);
      lines.push(JSON.stringify(record));
    }
  }
  if (lastOutput() === undefined) throw new Error('no output was produced');
  writeFileSync(out, `${lines.join('\n')}\n`);
  process.stderr.write(`wrote ${lines.length} results to ${out}\n`);
}

await main();
