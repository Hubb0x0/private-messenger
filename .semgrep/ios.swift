// Fixtures des règles .semgrep/ios.yml (semgrep --test).
func bad() {
    // ruleid: no-logging-ios
    print("secret")
    // ruleid: no-logging-ios
    NSLog("secret")
    // ruleid: no-network-outside-tor-ios
    let s = URLSession.shared
    // ruleid: no-device-identifiers-ios
    let id = UIDevice.current.identifierForVendor
}

func good() {
    // ok: no-logging-ios
    let text = describe(error)
}
