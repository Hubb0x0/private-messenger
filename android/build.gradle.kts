plugins {
    id("com.android.application") version "9.5.3" apply false
    // AGP 9 compile le Kotlin lui-même (plugin kotlin.android non appliqué) : cette ligne ne fait que
    // fixer la version du compilateur Kotlin utilisée.
    id("org.jetbrains.kotlin.android") version "2.4.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21" apply false
}
