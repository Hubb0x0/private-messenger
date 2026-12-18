// Exécute un scénario complet à travers les liaisons Kotlin générées (scripts/kotlin-bindings-test.sh).
// La bibliothèque native (fonctionnalité `in-process-relay`, sans réseau) est chargée par JNA.
plugins {
    kotlin("jvm") version "2.2.0"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0")
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
    sourceSets["main"].kotlin.srcDir(layout.buildDirectory.dir("generated/uniffi"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("jna.library.path", providers.gradleProperty("nativeDir").get())
    testLogging {
        events("passed", "failed")
        showStandardStreams = true
    }
}
