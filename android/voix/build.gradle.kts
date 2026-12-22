// Application compagnon « voix anonymisée » : aucune permission, aucun écran, un seul service isolé.
// La bibliothèque native et le modèle sont produits par scripts/voix-build.sh dans build/native/.
plugins {
    id("com.android.application")
}

android {
    namespace = "app.privatemessenger.voix"
    compileSdk = 37

    defaultConfig {
        applicationId = "app.privatemessenger.voix"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.0.1"
        ndk { abiFilters += listOf("arm64-v8a") }
    }
    buildTypes {
        release { isMinifyEnabled = false }
        debug { applicationIdSuffix = ".debug" }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].jniLibs.directories.add(layout.buildDirectory.dir("native/jniLibs").get().asFile.path)
    sourceSets["main"].assets.directories.add(layout.buildDirectory.dir("native/assets").get().asFile.path)
    // Le modèle est lu directement dans l'APK : il ne doit pas être compressé.
    androidResources { noCompress += "bin" }
    packaging { jniLibs { useLegacyPackaging = false } }
    lint {
        abortOnError = true
        checkReleaseBuilds = true
        error += listOf("MissingTranslation", "ExtraTranslation")
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

// Aucune dépendance. Les tests du compagnon sont dans ceux de l'application (`MaskTest`), qui compilent son
// vrai code ; son APK est contrôlé par scripts/apk-audit.py --companion.
