plugins {
    `java-library`
    `maven-publish`
    signing
}

group = providers.gradleProperty("cipherbird.group").get()
version = providers.gradleProperty("cipherbird.version").get()

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(22)
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-restricted", "-Werror"))
}

/** The API reference: every public symbol documented, and any doclint warning fails the build. */
tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).apply {
        encoding = "UTF-8"
        windowTitle = "CipherBird for the JVM ${project.version}"
        docTitle = "CipherBird for the JVM ${project.version}"
        addBooleanOption("Xdoclint:all", true)
        addBooleanOption("Xwerror", true)
        addBooleanOption("quiet", true)
    }
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.13.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.junit.jupiter:junit-jupiter-params")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

/** The unit tests run against the packed engine, or CIPHERBIRD_LIBRARY when it is set. */
tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

/** The license goes into META-INF of the jar, the sources jar and the javadoc jar. */
tasks.withType<Jar>().configureEach {
    from(layout.projectDirectory.file("LICENSE")) {
        into("META-INF")
    }
}

/** The engines staged by scripts/release/stage_desktop.sh jvm, packed as /native/<os>-<arch>/. */
tasks.processResources {
    from(layout.projectDirectory) {
        include("native/**")
    }
}

/** The checks and the recipe interop harness; compiled against the library, never packed. */
val demo: SourceSet = sourceSets.create("demo") {
    compileClasspath += sourceSets.main.get().output
    runtimeClasspath += sourceSets.main.get().output
}

fun registerDemo(name: String, main: String, what: String) = tasks.register<JavaExec>(name) {
    description = what
    group = "verification"
    classpath = demo.runtimeClasspath
    mainClass.set(main)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    providers.gradleProperty("demoArgs").orNull?.let { args(it.split(" ")) }
}

/** The runnable examples the README points to; compiled against the library, never packed. */
val examples: SourceSet = sourceSets.create("examples") {
    java.srcDir("examples")
    compileClasspath += sourceSets.main.get().output
    runtimeClasspath += sourceSets.main.get().output
}

val quickStart = tasks.register<JavaExec>("quickStart") {
    description = "Runs examples/QuickStart.java against the packed engine or CIPHERBIRD_LIBRARY."
    group = "verification"
    classpath = examples.runtimeClasspath
    mainClass.set("QuickStart")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

val smoke = registerDemo("smoke", "cipherbird.Main", "Runs the smoke checks against the packed engine or CIPHERBIRD_LIBRARY.")
val recipes = registerDemo("recipes", "cipherbird.RecipeVerify", "Runs the recipe checks, or the interop harness with -PdemoArgs=\"seal DIR\".")

tasks.check {
    dependsOn(smoke, recipes, quickStart)
}

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "cipherbird-jvm"
            from(components["java"])
            pom {
                name.set("CipherBird for the JVM")
                description.set("CipherBird cryptography engine for Java and Kotlin on the JVM (Java 22 or later) through the Foreign Function and Memory API, with the engines for macOS, Linux and Windows in the jar.")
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
