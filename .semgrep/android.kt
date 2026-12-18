// Fixtures des règles .semgrep/android.yml (code volontairement interdit).
package fixtures

fun logging() {
    // ruleid: no-logging-android
    android.util.Log.d("tag", "message")
    // ruleid: no-logging-android
    println("x")
    // ok: no-logging-android
    val printer = "Log est un mot"
}

fun network() {
    // ruleid: no-network-outside-tor-android
    val c = java.net.URL("https://example.org").openConnection()
    // ruleid: no-network-outside-tor-android
    val client = okhttp3.OkHttpClient()
    // ok: no-network-outside-tor-android
    val relay = "abc.onion:5223"
}

fun identifiers(r: android.content.ContentResolver) {
    // ruleid: no-device-identifiers-android
    val id = android.provider.Settings.Secure.getString(r, android.provider.Settings.Secure.ANDROID_ID)
    // ruleid: no-device-identifiers-android
    val model = android.os.Build.MODEL
    // ok: no-device-identifiers-android
    val patch = android.os.Build.VERSION.SECURITY_PATCH
}

fun prefs(c: android.content.Context) {
    // ruleid: no-plaintext-preferences-android
    c.getSharedPreferences("p", 0)
    // ok: no-plaintext-preferences-android
    val backend = "setPreference"
}
