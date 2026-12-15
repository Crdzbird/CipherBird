/** Parameters every suite shares so each library does the same work. */
import { fresh } from '../lib/cases.js';

/** Argon2id as bench/README.md fixes it: t=3, m=65536 KiB, p=1, 32-byte output. */
export const ARGON2 = { t: 3, mKiB: 65536, p: 1, outLen: 32 };

/**
 * A fresh 32-byte password of printable ASCII. CipherBird takes the password
 * as a C string, so it must not contain a zero byte.
 */
export const argon2Password = () => Buffer.from(fresh(16).toString('hex'), 'ascii');
