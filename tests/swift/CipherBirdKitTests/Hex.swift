import CipherBirdKit
import Foundation

extension Data {
    /// The bytes of a hex string; traps on malformed input, which only a
    /// broken test vector can be.
    init(hex: String) {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }

    /// Lowercase hex of the bytes.
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// The status a throwing body failed with, or nil if it did not throw a
/// CipherBirdError.
func status(of body: () throws -> Void) -> Int32? {
    do {
        try body()
    } catch let error as CipherBirdError {
        return error.status.rawValue
    } catch {
        return nil
    }
    return nil
}
