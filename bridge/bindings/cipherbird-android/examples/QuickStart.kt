import cipherbird.CipherBird

/**
 * The README's quick start: hashes, encrypts and signs a message, and returns
 * the lines it would print. Call it from an Activity, a ViewModel or a test.
 */
fun quickStart(): List<String> {
    val cb = CipherBird()
    val message = "attack at dawn".toByteArray()

    val digest = cb.sha256(message)
    val sha256 = digest.joinToString("") { "%02x".format(it) }

    val key = cb.randomBytes(32)
    val sealed = cb.xchacha20Encrypt(message, key)
    val opened = cb.xchacha20Decrypt(sealed, key)

    val verified = cb.ed25519Keygen().use { signer ->
        val signature = cb.ed25519Sign(message, signer.secretKey)
        cb.ed25519Verify(message, signature, signer.publicKey)
    }
    key.fill(0)
    return listOf("sha256: $sha256", "decrypted: ${String(opened)}", "verified: $verified")
}
