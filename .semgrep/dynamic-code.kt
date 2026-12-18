// Fixtures de la règle D12 (jamais compilées).
fun bad(context: Context) {
    // ruleid: no-dynamic-code-android
    val loader = DexClassLoader(path, dir, null, parent)
    // ruleid: no-dynamic-code-android
    val c = Class.forName(name)
    // ruleid: no-dynamic-code-android
    webView.loadUrl("https://example.org/app.js")
    // ruleid: no-dynamic-code-android
    System.load(downloadedPath)
}

fun good() {
    // ok: no-dynamic-code-android
    System.loadLibrary("pm_ffi")
    // ok: no-dynamic-code-android
    val messages = repository.loadMessages()
}
