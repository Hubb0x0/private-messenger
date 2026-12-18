// Fixtures de la règle D12 (jamais compilées).
func bad() {
    // ruleid: no-dynamic-code-ios
    let h = dlopen(path, RTLD_NOW)
    // ruleid: no-dynamic-code-ios
    let cls = NSClassFromString(name)
    // ruleid: no-dynamic-code-ios
    let web = WKWebView(frame: .zero)
}

func good() {
    // ok: no-dynamic-code-ios
    let messages = store.loadMessages()
}
