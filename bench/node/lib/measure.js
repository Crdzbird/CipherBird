/**
 * Times one operation the way bench/README.md asks: warm up, size a batch so
 * about ten fit in the time budget, run batches until the budget has passed
 * and enough batches ran, and report the median batch.
 */

const now = () => process.hrtime.bigint();

/** The full run, or the rough --quick run used to validate a harness. */
export function plan(quick) {
  return quick
    ? { warmupNs: 20e6, totalNs: 100e6, minBatches: 3 }
    : { warmupNs: 200e6, totalNs: 1e9, minBatches: 5 };
}

let sink;

function loopSync(fn, n) {
  const start = now();
  for (let i = 0; i < n; i++) sink = fn();
  return Number(now() - start);
}

async function loopAsync(fn, n) {
  const start = now();
  for (let i = 0; i < n; i++) sink = await fn();
  return Number(now() - start);
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/** Measures `fn` (awaited when `isAsync`) under plan `p`; returns { iters, nsPerOp }. */
export async function measure(fn, isAsync, p) {
  const loop = isAsync ? loopAsync : loopSync;
  let warmIters = 0;
  let warmNs = 0;
  while (warmNs < p.warmupNs) {
    const n = Math.max(1, warmIters);
    warmNs += await loop(fn, n);
    warmIters += n;
  }
  const iters = Math.max(1, Math.floor(p.totalNs / 10 / (warmNs / warmIters)));
  const perOp = [];
  let spent = 0;
  while (spent < p.totalNs || perOp.length < p.minBatches) {
    const ns = await loop(fn, iters);
    spent += ns;
    perOp.push(ns / iters);
  }
  return { iters, nsPerOp: median(perOp) };
}

/** The last output of the last measured call, read so no result is dead. */
export const lastOutput = () => sink;
