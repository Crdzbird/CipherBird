/// Marks the library's own recipe parts. Only this module can adopt it, so
/// a custom part can never claim a reserved id by posing as a built-in.
protocol BuiltinPart {}

/// The ids custom recipe parts may use; 0 to 127 are reserved.
let customPartIds: ClosedRange<UInt8> = 128...255

/// Throws unless a part is a built-in or has an id in the custom range.
func requireValidId(_ part: Any, _ id: UInt8, _ what: String) throws {
    if part is BuiltinPart || customPartIds.contains(id) {
        return
    }
    throw CipherBirdError(status: .argument, message: "custom \(what) ids must be in 128...255 (0 to 127 are reserved), got \(id)")
}
