/** Builders for the benchmark cases: the sizes of bench/README.md and fresh inputs. */
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/** The message sizes bench/README.md fixes for each sized operation. */
export const SIZES = {
  sha256: [64, 1024, 1048576],
  sha512: [1024, 1048576],
  'blake2b-256': [1024, 1048576],
  'blake3-256': [1024, 1048576],
  'hmac-sha256': [1024],
  'chacha20poly1305-ietf': [64, 1024, 1048576],
  xchacha20poly1305: [64, 1024, 1048576],
  aes256gcm: [64, 1024, 1048576],
  'aes256gcm-open': [1048576],
};

/** Fresh random bytes, made outside every timed loop. */
export const fresh = (n) => randomBytes(n);

/**
 * One case per README size of `op`. `make(message)` gets a fresh random
 * message of that size and returns the function to time.
 */
export function sized(op, make, extra = {}) {
  return SIZES[op].map((size) => ({ op, size, run: make(fresh(size)), ...extra }));
}

/** A case for an operation measured with no message (size 0) or a fixed-size one. */
export function single(op, size, run, extra = {}) {
  return { op, size, run, ...extra };
}

const MODULES = path.join(import.meta.dirname, '..', 'node_modules');

/** The version of an installed package, read from its own package.json at run time. */
export function packageVersion(name) {
  return JSON.parse(readFileSync(path.join(MODULES, name, 'package.json'), 'utf8')).version;
}
