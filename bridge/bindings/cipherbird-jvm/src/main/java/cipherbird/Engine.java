package cipherbird;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * The loaded engine and the C ABI v4 calling convention. Each call names a C
 * function and passes its inputs; the C signature follows from them: a
 * {@code byte[]} is a (pointer, length) pair, an {@link Arg} is one pointer,
 * an {@code Integer} is an int, a {@code Long} is a size_t or uint64_t, a
 * {@link MemorySegment} is a handle. The out-parameter, when there is one,
 * comes last. Downcall handles are made on first use and shared by threads.
 */
final class Engine implements AutoCloseable {
    /** CryptoBuffer: {@code uint8_t* data; size_t len}. */
    static final GroupLayout BUF = MemoryLayout.structLayout(ADDRESS.withName("data"), JAVA_LONG.withName("len"));
    /** CryptoKeyPair and CryptoKemEncapsResult: two CryptoBuffers. */
    static final GroupLayout PAIR = MemoryLayout.structLayout(BUF.withName("first"), BUF.withName("second"));

    private final Arena arena = Arena.ofShared();
    private final Linker linker = Linker.nativeLinker();
    private final SymbolLookup lookup;
    private final Map<String, MethodHandle> handles = new ConcurrentHashMap<>();

    Engine(Path path) {
        try {
            lookup = SymbolLookup.libraryLookup(path, arena);
        } catch (IllegalArgumentException e) {
            arena.close();
            throw new IllegalStateException("cipherbird: cannot load the engine at " + path, e);
        }
    }

    /** Calls a function whose result is one CryptoBuffer, and returns its bytes. */
    byte[] bytes(String name, Object... args) {
        return call(name, BUF, args, (status, out) -> {
            check(status);
            try {
                return read(out, 0);
            } finally {
                release("cipherbird_buffer_free", out);
            }
        });
    }

    /** Calls a function whose result is a two-buffer struct freed by {@code free}. */
    byte[][] pair(String name, String free, Object... args) {
        return call(name, PAIR, args, (status, out) -> {
            check(status);
            try {
                return new byte[][] {read(out, 0), read(out, BUF.byteSize())};
            } finally {
                release(free, out);
            }
        });
    }

    /** Calls a function whose result is a handle. */
    MemorySegment handle(String name, Object... args) {
        return call(name, ADDRESS, args, (status, out) -> {
            check(status);
            return out.get(ADDRESS, 0);
        });
    }

    /** Calls a function that only reports a status, and throws unless it is OK. */
    void run(String name, Object... args) {
        call(name, null, args, (status, out) -> {
            check(status);
            return null;
        });
    }

    /**
     * Calls a check: true when it holds, false when it does not or an argument
     * is malformed; any other status means it could not be made, and throws.
     */
    boolean holds(String name, Object... args) {
        return call(name, null, args, (status, out) -> switch (status) {
            case CipherBirdStatus.OK -> true;
            case CipherBirdStatus.VERIFY, CipherBirdStatus.ARGUMENT, CipherBirdStatus.FORMAT -> false;
            default -> throw failure(status);
        });
    }

    /** Calls {@code void name(void*)}, a free function. */
    void release(String name, MemorySegment pointer) {
        guarded(name, () -> {
            downcall(name, FunctionDescriptor.ofVoid(ADDRESS)).invoke(pointer);
            return null;
        });
    }

    /** Calls a function that takes nothing and returns an int it cannot fail to produce. */
    int intValue(String name) {
        return guarded(name, () -> (int) downcall(name, FunctionDescriptor.of(JAVA_INT)).invoke());
    }

    /** Calls a function that takes nothing and returns a static C string. */
    String string(String name) {
        return guarded(name, () -> cString((MemorySegment) downcall(name, FunctionDescriptor.of(ADDRESS)).invoke()));
    }

    @Override
    public void close() {
        arena.close();
    }

    @FunctionalInterface
    private interface Outcome<T> {
        T apply(int status, MemorySegment out) throws Throwable;
    }

    @FunctionalInterface
    private interface Body<T> {
        T run() throws Throwable;
    }

    private <T> T call(String name, MemoryLayout outLayout, Object[] args, Outcome<T> outcome) {
        try (Scratch sc = new Scratch()) {
            List<MemoryLayout> layouts = new ArrayList<>();
            List<Object> values = new ArrayList<>();
            for (Object a : args) marshal(sc, a, layouts, values);
            MemorySegment out = MemorySegment.NULL;
            if (outLayout != null) {
                out = sc.alloc(outLayout);
                layouts.add(ADDRESS);
                values.add(out);
            }
            FunctionDescriptor fd = FunctionDescriptor.of(JAVA_INT, layouts.toArray(MemoryLayout[]::new));
            MemorySegment result = out;
            return guarded(name, () -> outcome.apply((int) downcall(name, fd).invokeWithArguments(values), result));
        }
    }

    private static <T> T guarded(String name, Body<T> body) {
        try {
            return body.run();
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("cipherbird: the call to " + name + " failed", t);
        }
    }

    private static void marshal(Scratch sc, Object a, List<MemoryLayout> layouts, List<Object> values) {
        switch (a) {
            case byte[] b -> {
                layouts.add(ADDRESS);
                values.add(sc.copy(b));
                layouts.add(JAVA_LONG);
                values.add((long) b.length);
            }
            case Arg.Pointer p -> {
                layouts.add(ADDRESS);
                values.add(sc.copy(p.bytes()));
            }
            case Arg.Text t -> {
                layouts.add(ADDRESS);
                values.add(sc.cString(t.utf8()));
            }
            case Integer i -> {
                layouts.add(JAVA_INT);
                values.add(i);
            }
            case Long l -> {
                layouts.add(JAVA_LONG);
                values.add(l);
            }
            case MemorySegment m -> {
                layouts.add(ADDRESS);
                values.add(m);
            }
            default -> throw new IllegalArgumentException("cipherbird: cannot pass " + a.getClass() + " to C");
        }
    }

    private MethodHandle downcall(String name, FunctionDescriptor fd) {
        return handles.computeIfAbsent(name, n -> linker.downcallHandle(lookup.find(n).orElseThrow(() ->
                new CipherBirdException(CipherBirdStatus.UNAVAILABLE, "cipherbird: this engine has no " + n)), fd));
    }

    private void check(int status) throws Throwable {
        if (status != CipherBirdStatus.OK) throw failure(status);
    }

    /**
     * The exception for a failed call, with the engine's message. Called right
     * after the call on the same thread: the message is thread-local and the
     * next engine call replaces it.
     */
    private CipherBirdException failure(int status) throws Throwable {
        MemorySegment message = (MemorySegment) downcall("cipherbird_last_error", FunctionDescriptor.of(ADDRESS)).invoke();
        return new CipherBirdException(status, cString(message));
    }

    private static String cString(MemorySegment pointer) {
        return pointer.address() == 0 ? "" : pointer.reinterpret(Long.MAX_VALUE).getString(0);
    }

    private static byte[] read(MemorySegment struct, long offset) {
        MemorySegment data = struct.get(ADDRESS, offset);
        long len = struct.get(JAVA_LONG, offset + ADDRESS.byteSize());
        if (data.address() == 0 || len == 0) return new byte[0];
        return data.reinterpret(len).toArray(JAVA_BYTE);
    }
}
