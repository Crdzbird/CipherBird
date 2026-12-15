part of '../web_platform.dart';

final Map<String, Function> _registry44 = {
  'cipherbird_fec_decode':
      (
        Pointer<NativeType> data,
        int len,
        int scheme,
        int originalLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fec_decode', [
        data.address.toJS,
        len.toJS,
        scheme.toJS,
        originalLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_file_inspection_free': (Pointer<NativeType> r) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_file_inspection_free', [r.address.toJS]),
  'cipherbird_hidden_data_report_free': (Pointer<NativeType> r) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_hidden_data_report_free', [r.address.toJS]),
  'cipherbird_stego_inspect':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_inspect', [
            path.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_content_digest':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_content_digest', [
            path.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_detect_hidden':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_detect_hidden', [
            path.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_embed_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_embed_bytes', [
        cover.address.toJS,
        coverLen.toJS,
        format.toJS,
        payload.address.toJS,
        payloadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stego_extract_bytes':
      (
        Pointer<NativeType> stego,
        int stegoLen,
        int format,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_extract_bytes', [
        stego.address.toJS,
        stegoLen.toJS,
        format.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stego_capacity_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> outCapacity,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_capacity_bytes', [
        cover.address.toJS,
        coverLen.toJS,
        format.toJS,
        outCapacity.address.toJS,
      ]),
};
