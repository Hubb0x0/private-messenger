// Application Android (tâche 20). Dépendances uniquement depuis Google Maven et Maven Central ; aucune
// bibliothèque de services Google, d'analyse ou de publicité.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "private-messenger-android"
include(":app")
// Compagnon « voix anonymisée » : construit à part (scripts/voix-android.sh), avec `-Pvoix`.
if (providers.gradleProperty("voix").isPresent) include(":voix")
