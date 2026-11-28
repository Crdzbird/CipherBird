package cipherbird

/**
 * One native handle, freed exactly once. Every use and the close are
 * synchronized, so a handle shared between threads is never used while or
 * after it is freed; the engine's handles are not thread safe themselves.
 */
internal class NativeHandle(
    private var value: Long,
    private val name: String,
    private val free: (Long) -> Unit,
) {
    @Synchronized
    fun <T> withHandle(block: (Long) -> T): T {
        check(value != 0L) { "cipherbird: $name is closed" }
        return block(value)
    }

    @Synchronized
    fun close() {
        val current = value
        value = 0L
        if (current != 0L) free(current)
    }
}
