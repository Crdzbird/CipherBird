package cipherbird;

/**
 * How an argument that is not a (pointer, length) pair crosses into C. A plain
 * {@code byte[]} argument becomes {@code const uint8_t*, size_t}; these two
 * wrappers become a single pointer.
 */
sealed interface Arg permits Arg.Pointer, Arg.Text {
    /** A pointer to bytes whose length the C function fixes, such as a 32-byte digest. */
    record Pointer(byte[] bytes) implements Arg {}

    /** A NUL-terminated C string made from UTF-8 bytes that contain no NUL. */
    record Text(byte[] utf8) implements Arg {}

    /** {@code bytes} as a bare pointer, after checking it is exactly {@code size} bytes. */
    static Pointer exactly(byte[] bytes, int size, String what) {
        if (bytes.length != size) {
            throw new IllegalArgumentException("cipherbird: " + what + " is " + size + " bytes, got " + bytes.length);
        }
        return new Pointer(bytes);
    }

    /** {@code utf8} as a C string, refused when it holds a NUL byte, which would cut the string short. */
    static Text text(byte[] utf8, String what) {
        for (byte b : utf8) {
            if (b == 0) throw new IllegalArgumentException("cipherbird: " + what + " must not contain a NUL byte");
        }
        return new Text(utf8);
    }
}
