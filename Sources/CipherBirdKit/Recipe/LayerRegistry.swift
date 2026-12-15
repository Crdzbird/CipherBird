import Foundation

/// The layers an envelope can name by id: the built-ins and every layer
/// registered with ``CipherBirdRecipe/register(layer:)``. Safe to use from
/// any thread: every access holds the lock.
final class LayerRegistry: @unchecked Sendable {
    /// The one registry of the process.
    static let shared = LayerRegistry()

    private let lock = NSLock()
    private var layers: [UInt8: any ProtectionLayer] = [
        1: XChaCha20Layer(), 2: Aes256GcmLayer(), 3: CommittingLayer(), 4: MolecularLayer(),
    ]

    /// Adds a custom layer; refuses a reserved id or an id already taken
    /// under another wire name.
    func register(_ layer: any ProtectionLayer) throws {
        try requireValidId(layer, layer.id, "layer")
        lock.lock()
        defer { lock.unlock() }
        if let existing = layers[layer.id], existing.wireName != layer.wireName {
            throw CipherBirdError(status: .argument, message: "layer id \(layer.id) is already registered as \(existing.wireName)")
        }
        layers[layer.id] = layer
    }

    /// The layer with an id.
    func resolve(_ id: UInt8) throws -> any ProtectionLayer {
        lock.lock()
        defer { lock.unlock() }
        guard let layer = layers[id] else {
            throw CipherBirdError(status: .unavailable, message: "unknown protection layer id \(id); register it before opening")
        }
        return layer
    }
}
