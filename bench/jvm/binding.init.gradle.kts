/** Puts the CipherBird binding's Gradle build output under bench/jvm/build/binding. */
gradle.beforeProject {
    layout.buildDirectory.set(file(System.getenv("CIPHERBIRD_BENCH_BINDING_BUILD")))
}
