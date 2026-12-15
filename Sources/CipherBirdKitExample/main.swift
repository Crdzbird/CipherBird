import CipherBirdKit
import Foundation

do {
    print("CipherBird engine \(CipherBird.version)")

    let digest = try CipherBird.sha256(Data("abc".utf8))
    print("sha256(abc)  \(digest.map { String(format: "%02x", $0) }.joined())")

    let key = try CipherBird.symKeygen()
    let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
    let opened = try CipherBird.xchacha20Decrypt(sealed, key: key)
    print("xchacha20    \(String(decoding: opened, as: UTF8.self))")

    let signer = try CipherBird.hybridSigKeygen()
    let signature = try CipherBird.hybridSigSign(Data("release 2.0.0".utf8), secretKey: signer.secretKey)
    let valid = try CipherBird.hybridSigVerify(Data("release 2.0.0".utf8), signature: signature, publicKey: signer.publicKey)
    print("hybrid sig   \(valid)")

    let bob = try CipherBird.hybridKemKeygen()
    let sent = try CipherBird.hybridKemEncapsulate(publicKey: bob.publicKey)
    let received = try CipherBird.hybridKemDecapsulate(ciphertext: sent.ciphertext, secretKey: bob.secretKey)
    print("hybrid KEM   \(try CipherBird.secureEqual(received, sent.sharedSecret))")
} catch let error as CipherBirdError {
    print("failed: \(error)")
    exit(1)
}
