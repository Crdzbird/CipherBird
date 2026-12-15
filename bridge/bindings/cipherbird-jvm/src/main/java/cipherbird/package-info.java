/**
 * CipherBird for Java and Kotlin: hashing, AEAD encryption, signatures, key
 * exchange, post-quantum and hybrid KEMs and signatures, Argon2id, and
 * composable protection recipes, over the CipherBird engine's C ABI v4.
 *
 * <p>Start with {@link cipherbird.CipherBird}: create one, call its methods
 * with {@code byte[]} inputs, and close it when done. Failures are
 * {@link cipherbird.CipherBirdException}s carrying a
 * {@link cipherbird.CipherBirdStatus} code. For layered encryption with a
 * self-describing envelope that opens in every CipherBird binding, see
 * {@link cipherbird.Recipe} and {@link cipherbird.SecurityProfile}.
 */
package cipherbird;
