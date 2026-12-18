// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import PMKit
import SwiftUI
import UIKit
import UserNotifications

/// Réveils APNs (tâches 21/22 bis, désactivés par défaut) : jeton demandé seulement quand l'utilisateur
/// active les réveils ; notification locale au texte fixe, sans nom, contenu ni nombre.
@MainActor
final class ApplePush: PushPlatform {
    #if DEBUG
    let sandbox = true
    #else
    let sandbox = false
    #endif

    func register() async {
        // Autorisation d'afficher « Nouveau message » (le réveil lui-même n'en a pas besoin).
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert])
        UIApplication.shared.registerForRemoteNotifications()
    }

    func unregister() {
        UIApplication.shared.unregisterForRemoteNotifications()
    }

    func notifyNewMessages() {
        let content = UNMutableNotificationContent()
        content.title = AppModel.messageText
        // Identifiant fixe : une seule notification, remplacée (pas de nombre de messages).
        let request = UNNotificationRequest(identifier: "messages", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}

/// Modèle unique, partagé par l'interface et le délégué (réveils reçus en arrière-plan).
@MainActor
enum Shared {
    static let model: AppModel = {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("PrivateMessenger", isDirectory: true)
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                 attributes: [.protectionKey: FileProtectionType.complete])
        let factory = RustBackendFactory(
            directory: support,
            secrets: SecureEnclaveDeviceSecret(file: support.appendingPathComponent("device_secret")))
        // Horloge monotone qui avance aussi pendant la veille (au contraire de systemUptime).
        return AppModel(factory: factory, clock: { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1e9 },
                        push: ApplePush())
    }()
}

/// Délégué : refuse les claviers tiers (ils pourraient envoyer la saisie sur le réseau) et reçoit les
/// réveils APNs.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier) -> Bool {
        extensionPointIdentifier != .keyboard
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in await Shared.model.onPushToken(deviceToken) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Task { @MainActor in Shared.model.onPushTokenFailed() }
    }

    /// Réveil : une relève ordinaire, rien d'autre (règle A4). `userInfo` n'est jamais lu.
    func application(_ application: UIApplication,
                     didReceiveRemoteNotification userInfo: [AnyHashable: Any]) async -> UIBackgroundFetchResult {
        await Shared.model.handleWake() ? .newData : .noData
    }
}

@main
struct PrivateMessengerApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = Shared.model

    var body: some Scene {
        WindowGroup { RootView(model: model) }
    }
}
