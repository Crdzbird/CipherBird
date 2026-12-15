part of '../web_platform.dart';

final Map<String, Function> _registry16 = {
  'cipherbird_ed25519_sign':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ed25519_sign', [
        msg.address.toJS,
        msgLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_ed25519_verify':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> sig,
        int sigLen,
        Pointer<NativeType> publicKey,
        int pkLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ed25519_verify', [
        msg.address.toJS,
        msgLen.toJS,
        sig.address.toJS,
        sigLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
      ]),
  'cipherbird_x25519_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_x25519_keygen', [out.address.toJS]),
  'cipherbird_x25519_shared_secret':
      (
        Pointer<NativeType> ourSecret,
        int ourLen,
        Pointer<NativeType> theirPublic,
        int theirLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_x25519_shared_secret', [
        ourSecret.address.toJS,
        ourLen.toJS,
        theirPublic.address.toJS,
        theirLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_box_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_box_keygen', [out.address.toJS]),
  'cipherbird_box_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
        Pointer<NativeType> senderSec,
        int ssecLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_box_encrypt', [
        plaintext.address.toJS,
        ptLen.toJS,
        recipientPub.address.toJS,
        rpubLen.toJS,
        senderSec.address.toJS,
        ssecLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_box_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> senderPub,
        int spubLen,
        Pointer<NativeType> recipientSec,
        int rsecLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_box_decrypt', [
        ciphertext.address.toJS,
        ctLen.toJS,
        senderPub.address.toJS,
        spubLen.toJS,
        recipientSec.address.toJS,
        rsecLen.toJS,
        out.address.toJS,
      ]),
};
