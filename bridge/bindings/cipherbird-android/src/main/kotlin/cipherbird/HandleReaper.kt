package cipherbird

import java.lang.ref.PhantomReference
import java.lang.ref.ReferenceQueue
import java.util.Collections

/**
 * The fallback for a handle whose owner is dropped without close(): once the
 * owner is unreachable, a daemon thread frees the native state, which the
 * engine wipes. java.lang.ref.Cleaner needs API 33, so this is the same idea
 * on a phantom reference queue, which minSdk 26 has. close() stays the way to
 * free a handle on time; this only stops a forgotten one from living forever.
 */
internal object HandleReaper {
    private val queue = ReferenceQueue<Any>()
    private val live: MutableSet<Watch> = Collections.synchronizedSet(HashSet())

    private class Watch(owner: Any, val handle: NativeHandle) : PhantomReference<Any>(owner, queue)

    init {
        Thread(::drain, "cipherbird-handle-reaper").apply {
            isDaemon = true
            start()
        }
    }

    /** Frees [handle] when [owner] becomes unreachable, unless it was closed first. */
    fun watch(owner: Any, handle: NativeHandle) {
        live += Watch(owner, handle)
    }

    private fun drain() {
        while (true) {
            val watch = try {
                queue.remove() as Watch
            } catch (_: InterruptedException) {
                continue
            }
            live -= watch
            val _ = runCatching { watch.handle.close() }
        }
    }
}
