// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import PmFFI
import XCTest
@testable import PMKit

@MainActor
final class AppModelTests: XCTestCase {
    private let pass = Data("cheval correct pile agrafe".utf8)
    private let relay = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
    private var now: Double = 0
    private var factory: FakeFactory!
    private var model: AppModel!

    override func setUp() async throws {
        now = 0
        factory = FakeFactory()
        model = AppModel(factory: factory, clock: { [unowned self] in self.now },
                         timing: Timing(pollSecs: 0, idleCheckSecs: 0, noiseMinSecs: 0, noiseMaxSecs: 0))
    }

    private func onboard() async {
        await model.createAccount(passphrase: pass, confirm: pass, relay: relay)
    }

    private func addContact(_ name: String = "Alice") async -> String {
        await model.accept(link: "pm1:invitation", name: name)
        return factory.state.contacts.first { $0.name == name }!.id
    }

    func testOnboardingChecksThePassphraseBeforeCallingTheCore() async {
        XCTAssertEqual(model.screen, .onboarding)
        await model.createAccount(passphrase: pass, confirm: Data("autre phrase de passe".utf8), relay: relay)
        XCTAssertTrue(model.error!.contains("diffèrent"))
        await model.createAccount(passphrase: Data("court".utf8), confirm: Data("court".utf8), relay: relay)
        XCTAssertTrue(model.error!.contains("12 caractères"))
        await model.createAccount(passphrase: pass, confirm: pass, relay: "  ")
        XCTAssertTrue(model.error!.contains("relais"))
        XCTAssertEqual(factory.calls, 0)

        await onboard()
        XCTAssertEqual(model.screen, .contacts)
        XCTAssertTrue(model.unlocked)
        XCTAssertEqual(factory.state.prefs["relay"], relay)
    }

    func testInvitationAndConversation() async throws {
        await onboard()
        await model.invite()
        guard case let .invite(link) = model.screen else { return XCTFail("écran d'invitation attendu") }
        XCTAssertTrue(link.hasPrefix("pm1:"))
        await model.back()
        XCTAssertEqual(model.pending, 1)

        let alice = await addContact()
        XCTAssertEqual(model.screen, .conversation(alice))
        await model.send(alice, text: "bonjour")
        XCTAssertEqual(model.history.count, 1)

        factory.state.receive(alice, "salut")
        await model.pollOnce()
        XCTAssertEqual(model.online, true)
        XCTAssertEqual(model.history.map(\.content), [.text(text: "bonjour"), .text(text: "salut")])

        let sent = model.history[0].id
        await model.edit(alice, target: sent, text: "bonsoir")
        XCTAssertEqual(model.history[0].content, .text(text: "bonsoir"))
        await model.deleteForEveryone(alice, target: sent)
        XCTAssertEqual(model.history.count, 1)

        await model.sendAttachment(alice, mime: "image/png", name: "a.png", data: Data(count: AppModel.maxAttachmentBytes + 1))
        XCTAssertTrue(model.error!.contains("1 Mio"))
    }

    func testAChangedKeyBlocksSendingUntilAccepted() async throws {
        await onboard()
        let alice = await addContact()
        try factory.state.update(alice) { $0.identityChanged = true }
        await model.send(alice, text: "secret")
        XCTAssertTrue(model.error!.contains("a changé"))
        XCTAssertNil(factory.state.histories[alice])

        await model.show(.safety(alice))
        XCTAssertEqual(model.safety?.digits.count, 60)
        await model.verifyScanned(alice, scanned: Data([1, 2, 3]))
        XCTAssertTrue(model.error!.contains("ne correspond pas"))
        await model.acceptIdentityChange(alice)
        XCTAssertFalse(factory.state.contacts[0].identityChanged)
        await model.verifyScanned(alice, scanned: factory.state.qr)
        XCTAssertTrue(factory.state.contacts[0].verified)
    }

    func testLockClosesTheVaultAndHidesEverything() async {
        await onboard()
        _ = await addContact()
        model.lock()
        XCTAssertFalse(model.unlocked)
        XCTAssertEqual(model.screen, .unlock)
        XCTAssertTrue(model.contacts.isEmpty && model.history.isEmpty)
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertTrue(factory.opened[0].closed)

        await model.unlock(passphrase: Data("mauvaise phrase de passe".utf8))
        XCTAssertEqual(model.error, "Phrase de passe incorrecte.")
        XCTAssertFalse(model.unlocked)
        await model.unlock(passphrase: pass)
        XCTAssertTrue(model.unlocked)
        XCTAssertEqual(model.contacts.map(\.name), ["Alice"])
    }

    func testAutoLockAfterBackgroundDelayAndForegroundInactivity() async {
        await onboard()
        model.onBackground(); now += 30; model.onForeground()
        XCTAssertTrue(model.unlocked)
        model.onBackground(); now += 60; model.onForeground()
        XCTAssertFalse(model.unlocked)

        await model.unlock(passphrase: pass)
        now += AppModel.foregroundIdleSecs - 1
        model.checkIdle()
        XCTAssertTrue(model.unlocked)
        now += 1
        model.checkIdle()
        XCTAssertFalse(model.unlocked)
    }

    func testSettingsAreStoredInTheVault() async {
        await onboard()
        await model.setLockSecs(0)
        await model.setInactivityLimit(90)
        await model.setQueueExpiry(.week)
        await model.setNoise(true)
        XCTAssertEqual(factory.state.prefs["lock_secs"], "0")
        XCTAssertEqual(factory.state.inactivity, 90)
        XCTAssertEqual(factory.state.queueExpiry, .week)
        model.onBackground()
        XCTAssertFalse(model.unlocked, "délai immédiat")
        await model.unlock(passphrase: pass)
        XCTAssertEqual(model.settings.lockSecs, 0)
        XCTAssertEqual(model.settings.queueExpiry, .week)
        XCTAssertTrue(model.settings.noise)
    }

    func testErrorsNeverCarryDetails() {
        XCTAssertEqual(AppModel.describe(NSError(domain: "adresse secrète", code: 1)), "Erreur interne.")
        for e in CoreError.allCases {
            XCTAssertEqual(CoreError(e.error), e)
            XCTAssertFalse(AppModel.describe(e.error).isEmpty)
        }
    }
}

/// Appel réel à travers la liaison Swift et la bibliothèque Rust (sans réseau : échec avant Tor).
final class RealCoreTests: XCTestCase {
    func testTheRealCoreRejectsAMissingVaultWithoutDetails() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        XCTAssertThrowsError(
            try PrivateMessenger.open(vaultDir: dir.appendingPathComponent("vault").path,
                                      torDir: dir.appendingPathComponent("tor").path,
                                      passphrase: Data("phrase".utf8), deviceSecret: Data(count: 32))
        ) { error in
            XCTAssertEqual(CoreError(error), .vault)
        }
        XCTAssertThrowsError(
            try PrivateMessenger.open(vaultDir: dir.path, torDir: dir.path,
                                      passphrase: Data("phrase".utf8), deviceSecret: Data(count: 31))
        ) { error in
            XCTAssertEqual(CoreError(error), .invalidInput)
        }
    }
}

/// Faux système de notifications : enregistre les demandes du modèle.
@MainActor
final class FakePush: PushPlatform {
    let sandbox = true
    var registered = 0
    var unregistered = 0
    var shown = 0

    func register() async { registered += 1 }
    func unregister() { unregistered += 1 }
    func notifyNewMessages() { shown += 1 }
}

@MainActor
final class WakeTests: XCTestCase {
    private let pass = Data("cheval correct pile agrafe".utf8)
    private let relay = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
    private let wakeRelay = "zyxwvutsrqponmlkjihgfedcbazyxwvutsrqponmlkjihgfedcba765432.onion:5224"
    private let token = Data(repeating: 0xab, count: 32)
    private var factory: FakeFactory!
    private var push: FakePush!
    private var model: AppModel!

    override func setUp() async throws {
        factory = FakeFactory()
        push = FakePush()
        model = AppModel(factory: factory, clock: { 0 },
                         timing: Timing(pollSecs: 0, idleCheckSecs: 0, noiseMinSecs: 0, noiseMaxSecs: 0), push: push)
        await model.createAccount(passphrase: pass, confirm: pass, relay: relay)
    }

    private func enable() async {
        await model.enableWake(relay: wakeRelay, cover: .low)
        XCTAssertTrue(model.settings.wakePending)
        XCTAssertNil(factory.state.wake, "rien d'inscrit avant le jeton APNs")
        await model.onPushToken(token)
    }

    func testWakesAreOffByDefaultAndNothingIsRegistered() async {
        XCTAssertFalse(model.settings.wake || model.settings.wakePending)
        XCTAssertEqual(push.registered, 0)
        // Un jeton spontané (sans activation) n'inscrit rien ; même relais que les messages : refusé.
        await model.onPushToken(token)
        await model.enableWake(relay: relay, cover: .off)
        XCTAssertNotNil(model.error)
        XCTAssertNil(factory.state.wake)
        XCTAssertEqual(push.registered, 0)
        XCTAssertFalse(factory.state.calls.contains { $0.contains("Wake") })
    }

    func testAnApnsWakeTriggersOnlyANormalPollAndAContentFreeNotification() async throws {
        await enable()
        let w = try XCTUnwrap(factory.state.wake)
        XCTAssertEqual(w.relay, wakeRelay)
        XCTAssertEqual(w.service, .apns(token: token, sandbox: true))
        XCTAssertEqual(w.cover, .low)
        XCTAssertTrue(model.settings.wake)
        XCTAssertEqual(push.registered, 1)
        // Même jeton redonné par iOS : aucune nouvelle inscription ; jeton changé : nouvelle inscription.
        factory.state.calls = []
        await model.onPushToken(token)
        XCTAssertTrue(factory.state.calls.isEmpty)
        let other = Data(repeating: 0xcd, count: 32)
        await model.onPushToken(other)
        XCTAssertEqual(factory.state.calls, ["enableWake"])
        XCTAssertEqual(factory.state.wake?.service, .apns(token: other, sandbox: true))

        await model.accept(link: "pm1:invitation", name: "Alice")
        let alice = factory.state.contacts.first { $0.name == "Alice" }!.id
        factory.state.calls = []
        model.onBackground()
        factory.state.receive(alice, "tu dors ?")
        let first = await model.handleWake()
        let second = await model.handleWake()
        XCTAssertTrue(first)
        XCTAssertFalse(second)
        XCTAssertEqual(factory.state.calls, ["handleWake", "handleWake"])
        XCTAssertEqual(push.shown, 1, "une notification « Nouveau message », sans contenu")
        XCTAssertEqual(AppModel.messageText, "Nouveau message")

        // Coffre fermé : rien n'est possible.
        model.lock()
        factory.state.calls = []
        let locked = await model.handleWake()
        XCTAssertFalse(locked)
        XCTAssertTrue(factory.state.calls.isEmpty)
    }

    func testWakesCanBeDisabledAndALostRegistrationIsReported() async {
        await enable()
        await model.disableWake()
        XCTAssertNil(factory.state.wake)
        XCTAssertFalse(model.settings.wake)
        XCTAssertEqual(push.unregistered, 1)

        await enable()
        factory.state.events.append(.wakeLost)
        await model.pollOnce()
        XCTAssertFalse(model.settings.wake)
        XCTAssertEqual(push.unregistered, 2)
        XCTAssertNotNil(model.notice)
    }
}

final class FormatTests: XCTestCase {
    func testDurationsAndSystemVersionWarning() {
        XCTAssertEqual(duration(300), "5 min")
        XCTAssertEqual(duration(3_600), "1 h")
        XCTAssertEqual(duration(86_400), "1 j")
        XCTAssertEqual(duration(2_419_200), "4 sem.")
        XCTAssertEqual(duration(0), "0 s")
        XCTAssertTrue(SecurityPatch.tooOld(osVersion: OperatingSystemVersion(majorVersion: 17, minorVersion: 0, patchVersion: 0)))
        XCTAssertFalse(SecurityPatch.tooOld(osVersion: OperatingSystemVersion(majorVersion: SecurityPatch.currentMajor, minorVersion: 1, patchVersion: 0)))
    }
}
