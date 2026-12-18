// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import PMKit
import SwiftUI
import UIKit

/// Délégué : refuse les claviers tiers (ils pourraient envoyer la saisie sur le réseau).
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier) -> Bool {
        extensionPointIdentifier != .keyboard
    }
}

@main
struct PrivateMessengerApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model: AppModel

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("PrivateMessenger", isDirectory: true)
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                 attributes: [.protectionKey: FileProtectionType.complete])
        let factory = RustBackendFactory(
            directory: support,
            secrets: SecureEnclaveDeviceSecret(file: support.appendingPathComponent("device_secret")))
        // Horloge monotone qui avance aussi pendant la veille (au contraire de systemUptime).
        _model = State(initialValue: AppModel(factory: factory, clock: { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1e9 }))
    }

    var body: some Scene {
        WindowGroup { RootView(model: model) }
    }
}
