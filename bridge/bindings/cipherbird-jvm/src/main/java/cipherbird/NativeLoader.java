package cipherbird;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * Finds the engine to load. An explicit path wins: the {@code cipherbird.path}
 * system property, then the {@code CIPHERBIRD_LIBRARY} environment variable.
 * Otherwise the engine packed in the jar under
 * {@code /native/<os>-<arch>/} is copied to a temporary file once per process
 * and loaded from there.
 */
final class NativeLoader {
    private static Path cached;

    private NativeLoader() {}

    /** The engine's path, resolved and extracted on first use and reused after that. */
    static synchronized Path path() {
        if (cached == null) cached = resolve();
        return cached;
    }

    private static Path resolve() {
        String override = System.getProperty("cipherbird.path", System.getenv("CIPHERBIRD_LIBRARY"));
        if (override != null && !override.isEmpty()) return Path.of(override);
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String osTag = os.contains("mac") ? "darwin" : os.contains("win") ? "windows" : "linux";
        String archTag = arch.contains("aarch64") || arch.contains("arm64") ? "arm64" : "x64";
        String ext = osTag.equals("darwin") ? "dylib" : osTag.equals("windows") ? "dll" : "so";
        String resource = "/native/" + osTag + "-" + archTag + "/libcipherbird." + ext;
        return extract(resource, ext, os + "/" + arch);
    }

    private static Path extract(String resource, String ext, String platform) {
        try (InputStream in = NativeLoader.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("cipherbird: this jar has no engine for " + platform
                        + " (looked for " + resource + "); set CIPHERBIRD_LIBRARY or the cipherbird.path"
                        + " system property to the path of a CipherBird engine");
            }
            Path tmp = Files.createTempFile("libcipherbird", "." + ext);
            tmp.toFile().deleteOnExit();
            Files.copy(in, tmp, StandardCopyOption.REPLACE_EXISTING);
            return tmp;
        } catch (IOException e) {
            throw new UncheckedIOException("cipherbird: could not extract the packed engine " + resource, e);
        }
    }
}
