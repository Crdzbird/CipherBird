# CipherBird JNI binding. JNI_OnLoad in libcipherbird_jni.so registers the
# native methods of cipherbird.Jni by class name, method name and signature,
# and throws cipherbird.CipherBirdException through its (int status, String
# message) constructor, so R8 must keep those names in every app that uses
# the AAR.
-keep,includedescriptorclasses class cipherbird.Jni {
    native <methods>;
}
-keep class cipherbird.CipherBirdException {
    <init>(int, java.lang.String);
}
