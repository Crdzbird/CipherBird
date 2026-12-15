import cipherbird.CipherBird

/** The README's quick start in Kotlin. */
fun main() {
    CipherBird().use { cb ->
        val message = "attack at dawn".toByteArray()

        val key = cb.randomBytes(32)
        val sealed = cb.xchacha20Encrypt(message, key)
        println("decrypted: " + String(cb.xchacha20Decrypt(sealed, key)))

        cb.ed25519Keygen().use { signer ->
            val signature = cb.ed25519Sign(message, signer.secretKey())
            println("verified:  " + cb.ed25519Verify(message, signature, signer.publicKey()))
        }
    }
}
