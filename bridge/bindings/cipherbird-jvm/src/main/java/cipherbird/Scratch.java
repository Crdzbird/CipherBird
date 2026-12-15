package cipherbird;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * One call's native memory: a confined arena whose blocks are overwritten with
 * zeros before it closes, so the copies of keys and passwords handed to the
 * engine do not outlive the call.
 */
final class Scratch implements AutoCloseable {
    private final Arena arena = Arena.ofConfined();
    private final List<MemorySegment> blocks = new ArrayList<>();

    /** A native copy of {@code bytes}; at least one byte long so the pointer is never NULL. */
    MemorySegment copy(byte[] bytes) {
        MemorySegment m = arena.allocate(Math.max(1, bytes.length));
        MemorySegment.copy(bytes, 0, m, JAVA_BYTE, 0, bytes.length);
        blocks.add(m);
        return m;
    }

    /** A native NUL-terminated copy of {@code utf8}. */
    MemorySegment cString(byte[] utf8) {
        MemorySegment m = arena.allocate(utf8.length + 1L);
        MemorySegment.copy(utf8, 0, m, JAVA_BYTE, 0, utf8.length);
        m.set(JAVA_BYTE, utf8.length, (byte) 0);
        blocks.add(m);
        return m;
    }

    /** Zeroed native memory for an out-parameter of the given layout. */
    MemorySegment alloc(MemoryLayout layout) {
        MemorySegment m = arena.allocate(layout);
        blocks.add(m);
        return m;
    }

    @Override
    public void close() {
        for (MemorySegment m : blocks) m.fill((byte) 0);
        arena.close();
    }
}
