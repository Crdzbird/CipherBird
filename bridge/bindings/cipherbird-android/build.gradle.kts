import org.jetbrains.kotlin.gradle.dsl.JvmTarget

buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.5.0")
    }
}

plugins {
    id("com.android.library") version "9.5.3"
    `maven-publish`
    signing
}

group = providers.gradleProperty("cipherbird.group").get()
version = providers.gradleProperty("cipherbird.version").get()

val engineDir = layout.projectDirectory.dir("engines").asFile
val repoVectors = layout.projectDirectory.dir("../../../tests/vectors").asFile
val blake3Version = Regex("""(?m)^BLAKE3_VERSION="([^"]+)"""")
    .find(layout.projectDirectory.file("../../../scripts/android/lib/common.sh").asFile.readText())
    ?.groupValues?.get(1)
    ?: error("BLAKE3_VERSION is not set in scripts/android/lib/common.sh")
val blake3Tarball = layout.projectDirectory.file("../../../third_party/android/src/blake3-$blake3Version.tar.gz").asFile
val blake3VectorDir = layout.buildDirectory.dir("generated/blake3-vectors")

val blake3TestVectors = tasks.register<Copy>("blake3TestVectors") {
    description = "Extracts the official BLAKE3 test vectors from the pinned BLAKE3 source tarball."
    doFirst {
        check(blake3Tarball.isFile) {
            "missing $blake3Tarball: run scripts/android/build_all.sh once to fetch the pinned BLAKE3 source"
        }
    }
    from(tarTree(resources.gzip(blake3Tarball))) {
        include("*/test_vectors/test_vectors.json")
        eachFile { path = "blake3/$name" }
        includeEmptyDirs = false
    }
    into(blake3VectorDir)
}

tasks.matching { it.name.endsWith("AndroidTestAssets") }.configureEach {
    dependsOn(blake3TestVectors)
}

android {
    namespace = "cipherbird.android"
    compileSdk = 36
    ndkVersion = "30.0.16248370"

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        aarMetadata {
            minCompileSdk = 26
        }
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DCIPHERBIRD_ENGINE_DIR=${engineDir.absolutePath}",
                    "-DANDROID_STL=c++_static",
                )
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("androidTest").kotlin.directories.add("examples")
        getByName("androidTest").assets.directories.add(repoVectors.absolutePath)
        getByName("androidTest").assets.directories.add(blake3VectorDir.get().asFile.absolutePath)
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable")
        targetSdk = 36
    }

    testOptions {
        targetSdk = 36
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "cipherbird-android"
            afterEvaluate {
                from(components["release"])
            }
            pom {
                name.set("CipherBird for Android")
                description.set("JNI binding of the CipherBird cryptography engine for Android and Wear OS.")
                url.set("https://github.com/Crdzbird/CipherBird")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("crdzbird")
                        name.set("crdzbird")
                        url.set("https://github.com/Crdzbird")
                    }
                }
                issueManagement {
                    system.set("GitHub Issues")
                    url.set("https://github.com/Crdzbird/CipherBird/issues")
                }
                scm {
                    url.set("https://github.com/Crdzbird/CipherBird")
                    connection.set("scm:git:https://github.com/Crdzbird/CipherBird.git")
                    developerConnection.set("scm:git:ssh://git@github.com/Crdzbird/CipherBird.git")
                }
            }
        }
    }
    repositories {
        maven {
            name = "local"
            url = uri(layout.buildDirectory.dir("maven"))
        }
    }
}

/**
 * Signs the publication for Maven Central with the ASCII-armoured PGP key in
 * the signingInMemoryKey and signingInMemoryKeyPassword Gradle properties (set
 * them as ORG_GRADLE_PROJECT_signingInMemoryKey and
 * ORG_GRADLE_PROJECT_signingInMemoryKeyPassword). A release build,
 * -Pcipherbird.release, refuses to publish without a signature; any other
 * build signs only when a key is present.
 */
signing {
    val key = providers.gradleProperty("signingInMemoryKey")
    isRequired = providers.gradleProperty("cipherbird.release").isPresent
    if (key.isPresent) {
        useInMemoryPgpKeys(key.get(), providers.gradleProperty("signingInMemoryKeyPassword").getOrElse(""))
    }
    sign(publishing.publications["release"])
}
