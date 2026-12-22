// La bibliothèque native (libpm_ffi.so) et les liaisons Kotlin sont produites par
// scripts/android-build.sh dans build/rust/ ; elles ne sont jamais versionnées.
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.privatemessenger"
    compileSdk = 37

    defaultConfig {
        applicationId = "app.privatemessenger"
        // Android 9 : StrongBox et clés du keystore matériel.
        minSdk = 28
        // Dernière version d'Android (17) : comportements de sécurité les plus récents (DCL natif sûr,
        // CT par défaut, durcissement des lancements d'activité en arrière-plan).
        targetSdk = 37
        versionCode = 1
        versionName = "0.0.1"
        ndk { abiFilters += listOf("arm64-v8a") }
        // Scénarios sur émulateur (src/androidTest, docs/LOCAL_EMULATOR.md).
        manifestPlaceholders["voiceCompanion"] = "app.privatemessenger.voix"
        buildConfigField("String", "VOICE_COMPANION", "\"app.privatemessenger.voix\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
        // APK de debug (mesures sur téléphone) : identifiant distinct, installable à côté de la release
        // sans la remplacer ni partager ses données.
        debug {
            applicationIdSuffix = ".debug"
            manifestPlaceholders["voiceCompanion"] = "app.privatemessenger.voix.debug"
            buildConfigField("String", "VOICE_COMPANION", "\"app.privatemessenger.voix.debug\"")
            // Émulateurs (x86_64) : la bibliothèque n'est présente que si scripts/android-build.sh l'a
            // construite (PM_EMULATOR_ABI=x86_64). L'APK de release reste arm64-v8a seulement.
            ndk { abiFilters += listOf("x86_64") }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        // BuildConfig.DEBUG : écran « Mesures (debug) » et mesures du facteur, inactifs dans la release.
        buildConfig = true
    }
    // Dossiers produits avant Gradle par scripts/android-build.sh (chemins fixes, pas de tâche Gradle).
    sourceSets["main"].kotlin.directories.add(layout.buildDirectory.dir("rust/bindings").get().asFile.path)
    sourceSets["main"].jniLibs.directories.add(layout.buildDirectory.dir("rust/jniLibs").get().asFile.path)
    // Test du dialogue avec le vrai code du compagnon ; jamais dans l'APK de l'application.
    sourceSets["test"].kotlin.directories.add("../voix/src/main/kotlin")
    sourceSets["debug"].jniLibs.directories.add(layout.buildDirectory.dir("rust/jniLibs-emulator").get().asFile.path)
    testOptions {
        unitTests.isIncludeAndroidResources = true
        // Robolectric simule `SharedMemory` (bac à sable des médias) en touchant aux descripteurs de
        // fichiers de la JVM : accès à ouvrir explicitement pour la JVM des tests uniquement.
        unitTests.all {
            it.jvmArgs(
                "--add-opens=java.base/java.io=ALL-UNNAMED",
                "--add-exports=java.base/jdk.internal.access=ALL-UNNAMED",
            )
        }
    }
    lint {
        warningsAsErrors = false
        abortOnError = true
        checkReleaseBuilds = true
        // Traductions : une clé absente d'une langue, ou présente dans une seule, fait échouer le lint.
        error += listOf("MissingTranslation", "ExtraTranslation")
    }
    packaging { jniLibs { useLegacyPackaging = false } }
    dependenciesInfo {
        // Pas de bloc de dépendances chiffré par Google dans l'APK (builds reproductibles, F-Droid).
        includeInApk = false
        includeInBundle = false
    }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    // Guava (tirée par CameraX) : version corrigée de GHSA-xxph-c9ww-hj94 (vérification OSV, tâche 25).
    constraints {
        implementation("com.google.guava:guava:33.7.2-android") {
            because("GHSA-xxph-c9ww-hj94 : allocation non bornée à la désérialisation (corrigé en 33.7.2)")
        }
    }
    val composeBom = platform("androidx.compose:compose-bom:2026.06.01")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("androidx.camera:camera-camera2:1.6.2")
    implementation("androidx.camera:camera-lifecycle:1.6.2")
    implementation("androidx.camera:camera-view:1.6.2")
    implementation("com.google.zxing:core:3.5.4")
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    testImplementation(composeBom)
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("androidx.test:core:1.7.0")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    // Scénarios de bout en bout sur émulateur : jamais dans l'APK de l'application.
    androidTestImplementation(composeBom)
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    // Espresso 3.5 (tiré par compose ui-test) appelle une méthode retirée d'Android 16 : les étapes
    // échouaient sur l'émulateur API 37 (InputManager.getInstance). Version corrigée, tests seulement.
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
}
