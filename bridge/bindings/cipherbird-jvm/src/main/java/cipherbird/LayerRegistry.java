package cipherbird;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** The layers an envelope can name by id: the built-in four and every registered custom layer. */
final class LayerRegistry {
    private static final Map<Integer, ProtectionLayer> LAYERS = new ConcurrentHashMap<>();

    static {
        for (ProtectionLayer l : List.of(ProtectionLayer.XCHACHA20_POLY1305, ProtectionLayer.AES256_GCM,
                ProtectionLayer.COMMITTING, ProtectionLayer.MOLECULAR)) {
            LAYERS.put(l.id(), l);
        }
    }

    private LayerRegistry() {}

    static synchronized void register(ProtectionLayer layer) {
        Builtin.requireValidId(layer, layer.id(), "layer");
        ProtectionLayer existing = LAYERS.get(layer.id());
        if (existing != null && !existing.wireName().equals(layer.wireName())) {
            throw new IllegalStateException("cipherbird: layer id " + layer.id()
                    + " is already registered as '" + existing.wireName() + "'");
        }
        LAYERS.put(layer.id(), layer);
    }

    static ProtectionLayer byId(int id) {
        ProtectionLayer l = LAYERS.get(id);
        if (l == null) {
            throw new IllegalArgumentException("cipherbird: unknown protection layer id " + id
                    + "; ProtectionLayer.register() it before opening");
        }
        return l;
    }
}
