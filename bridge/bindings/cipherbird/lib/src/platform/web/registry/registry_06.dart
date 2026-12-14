part of '../web_platform.dart';

final Map<String, Function> _registry06 = {
  'cipherbird_token_issue_len':
      (Pointer<NativeType> format, int payloadLen, int footerLen) =>
          WebEngine.current.callInt('_cbw_cipherbird_token_issue_len', [
            format.address.toJS,
            payloadLen.toJS,
            footerLen.toJS,
          ]),
  'cipherbird_token_accept_cap': (Pointer<NativeType> format, int tokenLen) =>
      WebEngine.current.callInt('_cbw_cipherbird_token_accept_cap', [
        format.address.toJS,
        tokenLen.toJS,
      ]),
  'cipherbird_token_keygen':
      (
        Pointer<NativeType> format,
        Pointer<NativeType> secret,
        int secretCap,
        Pointer<NativeType> secretLen,
        Pointer<NativeType> pub,
        int pubCap,
        Pointer<NativeType> pubLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_keygen', [
        format.address.toJS,
        secret.address.toJS,
        secretCap.toJS,
        secretLen.address.toJS,
        pub.address.toJS,
        pubCap.toJS,
        pubLen.address.toJS,
      ]),
  'cipherbird_token_issue':
      (
        Pointer<NativeType> format,
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> footer,
        int footerLen,
        Pointer<NativeType> implicit,
        int implicitLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_issue', [
        format.address.toJS,
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
        key.address.toJS,
        keyLen.toJS,
        payload.address.toJS,
        payloadLen.toJS,
        footer.address.toJS,
        footerLen.toJS,
        implicit.address.toJS,
        implicitLen.toJS,
      ]),
  'cipherbird_token_accept':
      (
        Pointer<NativeType> format,
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> expectedFooter,
        int expectedFooterLen,
        Pointer<NativeType> implicit,
        int implicitLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_accept', [
        format.address.toJS,
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
        token.address.toJS,
        tokenLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        expectedFooter.address.toJS,
        expectedFooterLen.toJS,
        implicit.address.toJS,
        implicitLen.toJS,
      ]),
};
