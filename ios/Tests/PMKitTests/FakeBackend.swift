// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import PmFFI
@testable import PMKit

/// État persistant du faux cœur (survit au verrouillage, comme le coffre).
final class FakeState: @unchecked Sendable {
    var contacts: [ContactView] = []
    var histories: [String: [MessageView]] = [:]
    var prefs: [String: String] = [:]
    var events: [MessengerEvent] = []
    var inactivity: UInt32?
    var queueExpiry = QueueExpiry.relay
    var invitations: UInt32 = 0
    var noise = 0
    var counter = 0
    let qr = Data([7, 0, 255, 42])
    /// Inscription de réveil (relais, service, réveils factices), comme le cœur la garde.
    var wake: (relay: String, service: PushService, cover: CoverWakes)?
    /// Appels au cœur qui touchent au réseau, dans l'ordre.
    var calls: [String] = []

    func nextId() -> String {
        counter += 1
        return String(format: "%016x", counter)
    }

    func update(_ contact: String, _ change: (inout ContactView) -> Void) throws {
        guard let i = contacts.firstIndex(where: { $0.id == contact }) else { throw CoreError.notFound.error }
        change(&contacts[i])
    }

    func receive(_ contact: String, _ text: String) {
        let m = MessageView(id: nextId(), outgoing: false, at: 1_700_000_000, expiresAt: nil, replyTo: nil,
                            content: .text(text: text))
        histories[contact, default: []].append(m)
        events.append(.message(contact: contact, message: m))
    }
}

/// Faux cœur : mêmes signatures et mêmes erreurs que la liaison Rust.
final class FakeBackend: Backend, @unchecked Sendable {
    private let s: FakeState
    var closed = false

    init(_ state: FakeState) { s = state }

    private func open() throws -> FakeState {
        guard !closed else { throw CoreError.internal.error }
        return s
    }

    func close() { closed = true }

    func invite(relayAddress: String) throws -> String {
        guard relayAddress.hasSuffix(":5223") else { throw CoreError.invalidInput.error }
        try open().invitations += 1
        return "pm1:invitation-\(s.nextId())"
    }

    func accept(link: String, myRelay: String, name: String) throws -> String {
        guard link.hasPrefix("pm1:") else { throw CoreError.expired.error }
        let id = try open().nextId()
        s.contacts.append(ContactView(id: id, name: name, connected: true, verified: false, identityChanged: false,
                                      ephemeralSecs: 0))
        return id
    }

    func acceptIdentityChange(contact: String) throws {
        try open().update(contact) { $0.identityChanged = false; $0.verified = false }
    }

    func contacts() throws -> [ContactView] { try open().contacts }

    func deleteContact(contact: String) throws {
        try open().contacts.removeAll { $0.id == contact }
        s.histories[contact] = nil
    }

    func deleteForEveryone(contact: String, target: String) throws {
        try open().histories[contact]?.removeAll { $0.id == target }
    }

    func editText(contact: String, target: String, text: String) throws {
        guard let i = try open().histories[contact]?.firstIndex(where: { $0.id == target && $0.outgoing })
        else { throw CoreError.notFound.error }
        s.histories[contact]?[i].content = .text(text: text)
    }

    func history(contact: String) throws -> [MessageView] { try open().histories[contact] ?? [] }
    func inactivityLimit() throws -> UInt32? { try open().inactivity }
    func pendingInvitations() throws -> UInt32 { try open().invitations }

    func poll() throws -> [MessengerEvent] {
        try open().calls.append("poll")
        defer { s.events = [] }
        return s.events
    }

    func handleWake() throws -> [MessengerEvent] {
        try open().calls.append("handleWake")
        defer { s.events = [] }
        return s.events
    }

    func enableWake(wakeRelay: String, service: PushService, cover: CoverWakes, defaultRelay: String) throws {
        guard wakeRelay.hasSuffix(":5224"), wakeRelay != defaultRelay else { throw CoreError.invalidInput.error }
        try open().calls.append("enableWake")
        s.wake = (wakeRelay, service, cover)
    }

    func disableWake() throws {
        try open().calls.append("disableWake")
        s.wake = nil
    }

    func wakeRelay() throws -> String? { try open().wake?.relay }

    func postponeExpiry(contact: String) throws { try open().update(contact) { _ in } }
    func rename(contact: String, name: String) throws { try open().update(contact) { $0.name = name } }

    func safetyNumber(contact: String) throws -> SafetyNumberView {
        try open().update(contact) { _ in }
        return SafetyNumberView(digits: String(repeating: "0123456789", count: 6), qr: s.qr)
    }

    func sendAttachment(contact: String, kind: AttachmentType, mime: String, name: String?, data: Data) throws -> String {
        try add(contact, .attachment(kind: kind, mime: mime, name: name, data: data))
    }

    func sendNoise() throws -> Bool {
        try open().noise += 1
        return !s.contacts.isEmpty
    }

    func sendText(contact: String, text: String, replyTo: String?) throws -> String {
        try add(contact, .text(text: text))
    }

    private func add(_ contact: String, _ content: Content) throws -> String {
        guard let c = try open().contacts.first(where: { $0.id == contact }) else { throw CoreError.notFound.error }
        if c.identityChanged { throw CoreError.identityChanged.error }
        let id = s.nextId()
        s.histories[contact, default: []].append(
            MessageView(id: id, outgoing: true, at: 1_700_000_000, expiresAt: nil, replyTo: nil, content: content))
        return id
    }

    func setEphemeral(contact: String, seconds: UInt32) throws {
        try open().update(contact) { $0.ephemeralSecs = seconds }
    }

    func setInactivityLimit(days: UInt32?) throws { try open().inactivity = days }
    func setQueueExpiry(expiry: QueueExpiry) throws { try open().queueExpiry = expiry }

    func verifyScanned(contact: String, scanned: Data) throws -> Bool {
        let ok = try scanned == open().qr
        if ok { try s.update(contact) { $0.verified = true } }
        return ok
    }

    func preference(name: String) throws -> String? { try open().prefs[name] }

    func setPreference(name: String, value: String?) throws {
        guard !name.isEmpty else { throw CoreError.invalidInput.error }
        try open().prefs[name] = value
    }

    func verifyPassphrase(passphrase: Data, deviceSecret: Data) throws -> Bool { unused() }

    // Groupes : pas encore dans l'interface iOS.
    func addMember(group: String, contact: String) throws { unused() }
    func createGroup(relayAddress: String, displayName: String) throws -> String { unused() }
    func groupMembers(group: String) throws -> [MemberView] { unused() }
    func groups() throws -> [String] { unused() }
    func leaveGroup(group: String) throws { unused() }
    func removeMember(group: String, index: UInt32) throws { unused() }
    func sendGroupText(group: String, text: String) throws -> String { unused() }
    func shareGroupKey(contact: String, relayAddress: String, displayName: String) throws { unused() }

    private func unused() -> Never { fatalError("non utilisé par l'application") }
}

final class FakeFactory: BackendFactory, @unchecked Sendable {
    let state = FakeState()
    var opened: [FakeBackend] = []
    var calls = 0
    private var stored: Data?

    func exists() -> Bool { stored != nil }

    func create(passphrase: Data) throws -> Backend {
        guard stored == nil else { throw CoreError.vault.error }
        calls += 1
        stored = passphrase
        let b = FakeBackend(state)
        opened.append(b)
        return b
    }

    func open(passphrase: Data) throws -> Backend {
        calls += 1
        guard let stored else { throw CoreError.vault.error }
        guard passphrase == stored else { throw CoreError.wrongCredentials.error }
        let b = FakeBackend(state)
        opened.append(b)
        return b
    }

    func verify(_ backend: Backend, passphrase: Data) throws -> Bool { passphrase == stored }
}
