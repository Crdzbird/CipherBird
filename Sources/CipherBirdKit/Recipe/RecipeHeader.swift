import Foundation

/// The envelope header of a ``CipherBirdRecipe``, the wire format every
/// binding shares: magic `CLRC`, version, key source id, signature id,
/// layer count, the layer ids, a 16-byte salt and the Argon2id cost as two
/// big-endian 32-bit numbers. Every layer binds it as AAD.
struct RecipeHeader {
    static let magic = Data("CLRC".utf8)
    static let version: UInt8 = 1
    static let saltLength = 16

    let bytes: Data
    let sourceId: UInt8
    let signatureId: UInt8
    let layerIds: [UInt8]
    let salt: Data
    let argon2Ops: UInt64
    let argon2Memory: Int

    /// The header of a new envelope.
    init(sourceId: UInt8, signatureId: UInt8, layerIds: [UInt8], salt: Data, argon2Ops: UInt64, argon2Memory: Int) {
        var out = Self.magic
        out.append(contentsOf: [Self.version, sourceId, signatureId, UInt8(layerIds.count)])
        out.append(contentsOf: layerIds)
        out.append(salt)
        out.append(bigEndian32(UInt32(truncatingIfNeeded: argon2Ops)))
        out.append(bigEndian32(UInt32(truncatingIfNeeded: argon2Memory)))
        bytes = out
        self.sourceId = sourceId
        self.signatureId = signatureId
        self.layerIds = layerIds
        self.salt = salt
        self.argon2Ops = argon2Ops
        self.argon2Memory = argon2Memory
    }

    /// The header at the start of a zero-based envelope.
    init(parsing env: Data) throws {
        guard env.count >= 8 + Self.saltLength + 8 else {
            throw CipherBirdError(status: .format, message: "recipe envelope too short")
        }
        guard env.prefix(4) == Self.magic else {
            throw CipherBirdError(status: .format, message: "not a CipherBird recipe envelope")
        }
        guard env[4] == Self.version else {
            throw CipherBirdError(status: .format, message: "unsupported recipe envelope version \(env[4])")
        }
        let count = Int(env[7])
        let length = 8 + count + Self.saltLength + 8
        guard env.count >= length else {
            throw CipherBirdError(status: .format, message: "truncated recipe envelope header")
        }
        let saltStart = 8 + count
        let costStart = saltStart + Self.saltLength
        bytes = env.prefix(length)
        sourceId = env[5]
        signatureId = env[6]
        layerIds = Array(env[8..<saltStart])
        salt = env.subdata(in: saltStart..<costStart)
        argon2Ops = UInt64(readBigEndian32(env, at: costStart))
        argon2Memory = Int(readBigEndian32(env, at: costStart + 4))
    }
}

/// Four big-endian bytes of a number.
func bigEndian32(_ value: UInt32) -> Data {
    Data([UInt8(value >> 24 & 0xFF), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)])
}

/// The big-endian number at an offset of zero-based data.
func readBigEndian32(_ data: Data, at offset: Int) -> UInt32 {
    data[offset..<offset + 4].reduce(0) { $0 << 8 | UInt32($1) }
}
