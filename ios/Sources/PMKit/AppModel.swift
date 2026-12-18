// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import Observation
import PmFFI

/// Écran affiché.
public enum Screen: Equatable {
    case onboarding, unlock, contacts, accept, settings
    /// Réveils APNs : explication et activation (tâches 21/22 bis).
    case wake
    case invite(String)
    case conversation(String)
    case safety(String)
}

/// Réglages de l'application, conservés chiffrés dans le coffre.
public struct Settings: Equatable {
    public var relay = ""
    public var lockSecs: Int64 = 60
    public var inactivityDays: UInt32?
    public var queueExpiry: QueueExpiry = .relay
    public var noise = false
    /// Réveils actifs (inscription auprès d'un relais de réveil ; désactivés par défaut).
    public var wake = false
    /// Jeton APNs demandé à iOS, inscription pas encore faite.
    public var wakePending = false
    public var wakeRelay = ""
    public var wakeCover: CoverWakes = .off
}

/// Ce que le modèle demande au système pour les réveils APNs ; remplacé dans les tests.
@MainActor
public protocol PushPlatform: AnyObject {
    /// Environnement de développement d'Apple (build de débogage).
    var sandbox: Bool { get }
    /// Demande l'autorisation d'afficher « Nouveau message » puis un jeton APNs ; iOS répond par
    /// `AppModel.onPushToken` ou `AppModel.onPushTokenFailed`.
    func register() async
    /// Renonce aux notifications distantes.
    func unregister()
    /// Notification locale sans contenu ni nom (« Nouveau message »).
    func notifyNewMessages()
}

/// Cadence des tâches de fond (0 = désactivée, pour les tests).
public struct Timing {
    public var pollSecs: Double = 10
    public var idleCheckSecs: Double = 15
    public var noiseMinSecs: Double = 30
    public var noiseMaxSecs: Double = 300
    public init(pollSecs: Double = 10, idleCheckSecs: Double = 15, noiseMinSecs: Double = 30, noiseMaxSecs: Double = 300) {
        self.pollSecs = pollSecs
        self.idleCheckSecs = idleCheckSecs
        self.noiseMinSecs = noiseMinSecs
        self.noiseMaxSecs = noiseMaxSecs
    }
}

/// Exécute les appels au cœur (bloquants : coffre, Tor) un par un, hors du fil principal.
final class Worker: @unchecked Sendable {
    private let queue = DispatchQueue(label: "app.privatemessenger.core")

    func run<T>(_ op: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { continuation.resume(with: Result { try op() }) }
        }
    }
}

/// État de l'application et actions de l'utilisateur (même logique que l'application Android).
@MainActor
@Observable
public final class AppModel {
    nonisolated public static let minPassphraseLength = 12
    nonisolated public static let foregroundIdleSecs: Double = 300
    nonisolated public static let lockChoices: [Int64] = [0, 30, 60, 300, 900]
    nonisolated public static let maxAttachmentBytes = 1 << 20

    public private(set) var screen: Screen
    public private(set) var busy = false
    public private(set) var error: String?
    public private(set) var notice: String?
    public private(set) var contacts: [ContactView] = []
    public private(set) var pending: UInt32 = 0
    public private(set) var history: [MessageView] = []
    public private(set) var safety: SafetyNumberView?
    public private(set) var online: Bool?
    public private(set) var settings = Settings()

    @ObservationIgnored private let factory: BackendFactory
    @ObservationIgnored private let clock: () -> Double
    @ObservationIgnored private let timing: Timing
    @ObservationIgnored private let worker = Worker()
    @ObservationIgnored private var backend: Backend?
    @ObservationIgnored private var loops: [Task<Void, Never>] = []
    @ObservationIgnored private var lastInteraction: Double = 0
    @ObservationIgnored private var backgroundSince: Double?
    @ObservationIgnored private let push: PushPlatform?
    /// Jeton APNs inscrit (iOS peut redonner le même : rien à refaire).
    @ObservationIgnored private var wakeToken: Data?

    /// Seul texte jamais affiché dans une notification de message.
    nonisolated public static let messageText = "Nouveau message"

    public init(factory: BackendFactory, clock: @escaping () -> Double, timing: Timing = Timing(),
                push: PushPlatform? = nil) {
        self.factory = factory
        self.clock = clock
        self.timing = timing
        self.push = push
        screen = factory.exists() ? .unlock : .onboarding
    }

    /// Vrai si le coffre est ouvert.
    public var unlocked: Bool { backend != nil }

    // MARK: Compte et verrouillage

    /// Crée le compte. Les copies de la phrase de passe tenues ici sont effacées.
    public func createAccount(passphrase: Data, confirm: Data, relay: String) async {
        var passphrase = passphrase
        var confirm = confirm
        defer {
            passphrase.resetBytes(in: 0..<passphrase.count)
            confirm.resetBytes(in: 0..<confirm.count)
        }
        let relay = relay.trimmingCharacters(in: .whitespacesAndNewlines)
        if passphrase.count < Self.minPassphraseLength {
            error = "La phrase de passe doit compter au moins \(Self.minPassphraseLength) caractères."
        } else if !Self.constantTimeEqual(passphrase, confirm) {
            error = "Les deux phrases de passe diffèrent."
        } else if relay.isEmpty {
            error = "Indiquez l'adresse d'un relais (service onion)."
        } else {
            let factory = self.factory
            let secret = passphrase
            await openWith {
                let b = try factory.create(passphrase: secret)
                try b.setPreference(name: Pref.relay, value: relay)
                return b
            }
        }
    }

    /// Déverrouille.
    public func unlock(passphrase: Data) async {
        var passphrase = passphrase
        defer { passphrase.resetBytes(in: 0..<passphrase.count) }
        let factory = self.factory
        let secret = passphrase
        await openWith { try factory.open(passphrase: secret) }
    }

    private func openWith(_ op: @escaping () throws -> Backend) async {
        guard !busy else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let b = try await worker.run(op)
            settings = try await worker.run { try Self.readSettings(b) }
            backend = b
            lastInteraction = clock()
            backgroundSince = nil
            screen = .contacts
            await refresh(b)
            startLoops(b)
        } catch {
            self.error = Self.describe(error)
        }
    }

    /// Verrouille : ferme le coffre et efface l'état affiché.
    public func lock() {
        guard let b = backend else { return }
        backend = nil
        loops.forEach { $0.cancel() }
        loops = []
        contacts = []
        history = []
        safety = nil
        pending = 0
        online = nil
        notice = nil
        error = nil
        screen = .unlock
        Task { _ = try? await worker.run { b.close() } }
    }

    /// Interaction de l'utilisateur.
    public func touch() { lastInteraction = clock() }

    /// Passage en arrière-plan.
    public func onBackground() {
        backgroundSince = clock()
        if settings.lockSecs == 0 { lock() }
    }

    /// Retour au premier plan : verrouille si l'absence a dépassé le délai.
    public func onForeground() {
        guard let since = backgroundSince else { return }
        backgroundSince = nil
        if clock() - since >= Double(settings.lockSecs) { lock() } else { touch() }
    }

    /// Verrouille après 5 minutes sans interaction au premier plan.
    public func checkIdle() {
        if backend != nil, backgroundSince == nil, clock() - lastInteraction >= Self.foregroundIdleSecs {
            lock()
        }
    }

    // MARK: Navigation

    public func show(_ target: Screen) async {
        guard let b = backend else { return }
        error = nil
        notice = nil
        history = []
        safety = nil
        screen = target
        await refresh(b)
        if case let .safety(contact) = target {
            do {
                let number = try await worker.run { try b.safetyNumber(contact: contact) }
                if backend === b { safety = number }
            } catch {
                self.error = Self.describe(error)
            }
        }
    }

    public func back() async {
        switch screen {
        case let .safety(contact): await show(.conversation(contact))
        case .invite, .accept, .conversation, .settings: await show(.contacts)
        case .wake: await show(.settings)
        default: break
        }
    }

    public func dismissNotice() {
        notice = nil
        error = nil
    }

    // MARK: Contacts

    public func invite() async {
        let relay = settings.relay
        await act({ try $0.invite(relayAddress: relay) }) { self.screen = .invite($0) }
    }

    public func accept(link: String, name: String) async {
        let link = link.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !link.isEmpty, !name.isEmpty else {
            error = "Indiquez un nom et l'invitation."
            return
        }
        let relay = settings.relay
        await act({ try $0.accept(link: link, myRelay: relay, name: name) }) { self.screen = .conversation($0) }
    }

    public func rename(_ contact: String, to name: String) async {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        await act { try $0.rename(contact: contact, name: name) }
    }

    public func deleteContact(_ contact: String) async {
        await act({ try $0.deleteContact(contact: contact) }) { self.screen = .contacts }
    }

    public func postponeExpiry(_ contact: String) async {
        await act({ try $0.postponeExpiry(contact: contact) }) { self.notice = "Expiration repoussée." }
    }

    public func verifyScanned(_ contact: String, scanned: Data) async {
        await act({ b in (try b.verifyScanned(contact: contact, scanned: scanned), try b.safetyNumber(contact: contact)) }) {
            self.safety = $0.1
            if $0.0 {
                self.notice = "Contact vérifié."
            } else {
                self.error = "Le QR ne correspond pas : ne faites pas confiance à cette conversation."
            }
        }
    }

    public func acceptIdentityChange(_ contact: String) async {
        await act({ try $0.acceptIdentityChange(contact: contact) }) { self.notice = "Nouvelle clé acceptée." }
    }

    // MARK: Messages

    public func send(_ contact: String, text: String) async {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        await act { _ = try $0.sendText(contact: contact, text: text, replyTo: nil) }
    }

    public func edit(_ contact: String, target: String, text: String) async {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        await act { try $0.editText(contact: contact, target: target, text: text) }
    }

    public func deleteForEveryone(_ contact: String, target: String) async {
        await act { try $0.deleteForEveryone(contact: contact, target: target) }
    }

    public func sendAttachment(_ contact: String, mime: String, name: String?, data: Data) async {
        guard !data.isEmpty, data.count <= Self.maxAttachmentBytes else {
            error = "Pièce jointe vide ou trop grande (1 Mio au plus)."
            return
        }
        let kind: AttachmentType = (mime == "image/jpeg" || mime == "image/png") ? .image
            : mime.hasPrefix("audio/") ? .voice : .file
        await act { _ = try $0.sendAttachment(contact: contact, kind: kind, mime: mime, name: name, data: data) }
    }

    public func setEphemeral(_ contact: String, seconds: UInt32) async {
        await act { try $0.setEphemeral(contact: contact, seconds: seconds) }
    }

    // MARK: Réglages

    public func setRelay(_ relay: String) async {
        let relay = relay.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !relay.isEmpty else { return }
        await save(Pref.relay, relay) { $0.relay = relay }
    }

    public func setLockSecs(_ secs: Int64) async { await save(Pref.lock, String(secs)) { $0.lockSecs = secs } }

    public func setNoise(_ on: Bool) async { await save(Pref.noise, on ? "1" : "0") { $0.noise = on } }

    public func setInactivityLimit(_ days: UInt32?) async {
        await act({ try $0.setInactivityLimit(days: days) }) { self.settings.inactivityDays = days }
    }

    public func setQueueExpiry(_ expiry: QueueExpiry) async {
        await act({
            try $0.setQueueExpiry(expiry: expiry)
            try $0.setPreference(name: Pref.queueExpiry, value: Self.name(of: expiry))
        }) { self.settings.queueExpiry = expiry }
    }

    // MARK: Réveils APNs (tâches 21/22 bis, désactivés par défaut)

    /// Active les réveils : demande un jeton APNs ; l'inscription auprès du relais de réveil suit sa
    /// réception ([onPushToken]).
    public func enableWake(relay: String, cover: CoverWakes) async {
        guard let push, backend != nil else { return }
        let relay = relay.trimmingCharacters(in: .whitespacesAndNewlines)
        if relay.isEmpty {
            error = "Indiquez l'adresse du relais de réveil."
            return
        }
        if relay == settings.relay {
            error = "Le relais de réveil doit être différent du relais de messages."
            return
        }
        await act({
            try $0.setPreference(name: Pref.wakeRelay, value: relay)
            try $0.setPreference(name: Pref.wakeCover, value: Self.name(of: cover))
        }) {
            self.settings.wakeRelay = relay
            self.settings.wakeCover = cover
            self.settings.wakePending = true
        }
        if settings.wakePending { await push.register() }
    }

    /// Jeton APNs fourni par iOS (activation, ou renouvellement : nouvelle inscription, nouvelle adresse).
    public func onPushToken(_ token: Data) async {
        guard let b = backend, settings.wake || settings.wakePending else { return }
        if settings.wake, let current = wakeToken, Self.constantTimeEqual(current, token) { return }
        let s = settings
        let sandbox = push?.sandbox ?? false
        do {
            try await worker.run {
                try b.enableWake(wakeRelay: s.wakeRelay, service: .apns(token: token, sandbox: sandbox),
                                 cover: s.wakeCover, defaultRelay: s.relay)
            }
            guard backend === b else { return }
            wakeToken = token
            settings.wake = true
            settings.wakePending = false
            notice = "Réveils activés."
        } catch {
            guard backend === b else { return }
            settings.wakePending = false
            self.error = "Le relais de réveil a refusé l'inscription."
        }
    }

    /// iOS n'a pas fourni de jeton.
    public func onPushTokenFailed() {
        guard settings.wakePending else { return }
        settings.wakePending = false
        error = "iOS n'a pas fourni de jeton de notification."
    }

    /// Désactive les réveils : supprime l'inscription et prévient les contacts.
    public func disableWake() async {
        await act({ try $0.disableWake() }) {
            self.settings.wake = false
            self.settings.wakePending = false
            self.push?.unregister()
        }
    }

    /// Notification distante reçue : une relève ordinaire, rien d'autre (règle A4) ; son contenu n'est
    /// jamais lu. Coffre fermé : rien n'est possible. Vrai si de nouveaux messages sont arrivés.
    @discardableResult
    public func handleWake() async -> Bool {
        await pollOnce(wake: true)
    }

    private func save(_ name: String, _ value: String, _ update: @escaping (inout Settings) -> Void) async {
        await act({ try $0.setPreference(name: name, value: value) }) { update(&self.settings) }
    }

    // MARK: Relève

    /// Relève les files une fois (`wake` : à la suite d'un réveil, même relève). Vrai si de nouveaux
    /// messages sont arrivés.
    @discardableResult
    public func pollOnce(wake: Bool = false) async -> Bool {
        guard let b = backend else { return false }
        let events: [MessengerEvent]
        do {
            events = try await worker.run { try wake ? b.handleWake() : b.poll() }
        } catch {
            if backend === b { online = false }
            return false
        }
        guard backend === b else { return false }
        online = true
        let incoming = events.contains {
            switch $0 {
            case .message, .contactConnected, .contactRequested, .groupMessage: return true
            default: return false
            }
        }
        if incoming && backgroundSince != nil { push?.notifyNewMessages() }
        for event in events {
            switch event {
            case .wakeLost:
                settings.wake = false
                push?.unregister()
                notice = "Réveils perdus (relais de réveil) : réactivez-les dans les réglages."
            case .identityChanged:
                notice = "La clé d'un contact a changé : envoi bloqué jusqu'à votre vérification."
            case .inactivityWarning:
                notice = "Un contact inactif sera bientôt supprimé (voir la conversation)."
            case .contactExpired:
                notice = "Un contact inactif a été supprimé."
            default:
                break
            }
        }
        if !events.isEmpty { await refresh(b) }
        return incoming
    }

    private func startLoops(_ b: Backend) {
        var tasks: [Task<Void, Never>] = []
        if timing.pollSecs > 0 {
            let every = timing.pollSecs
            tasks.append(Task { [weak self] in
                while !Task.isCancelled {
                    await self?.pollOnce()
                    try? await Task.sleep(nanoseconds: UInt64(every * 1e9))
                }
            })
        }
        if timing.idleCheckSecs > 0 {
            let every = timing.idleCheckSecs
            tasks.append(Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: UInt64(every * 1e9))
                    self?.checkIdle()
                }
            })
        }
        if timing.noiseMaxSecs > 0 {
            let (low, high) = (timing.noiseMinSecs, timing.noiseMaxSecs)
            let worker = self.worker
            tasks.append(Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: UInt64(Double.random(in: low...high) * 1e9))
                    if self?.settings.noise == true {
                        _ = try? await worker.run { try b.sendNoise() }
                    }
                }
            })
        }
        loops = tasks
    }

    // MARK: Outils

    private func act<T>(_ op: @escaping (Backend) throws -> T, done: @escaping (T) -> Void = { _ in }) async {
        guard let b = backend else { return }
        touch()
        busy = true
        error = nil
        notice = nil
        defer { busy = false }
        do {
            let result = try await worker.run { try op(b) }
            guard backend === b else { return }
            done(result)
            await refresh(b)
        } catch {
            if backend === b { self.error = Self.describe(error) }
        }
    }

    private func refresh(_ b: Backend) async {
        var current: String?
        if case let .conversation(c) = screen { current = c }
        do {
            let (list, count, messages) = try await worker.run {
                (try b.contacts(), try b.pendingInvitations(), try current.map { try b.history(contact: $0) })
            }
            guard backend === b else { return }
            contacts = list
            pending = count
            if let current, case let .conversation(c) = screen, c == current { history = messages ?? [] }
        } catch {
            if backend === b { self.error = Self.describe(error) }
        }
    }

    private enum Pref {
        static let relay = "relay"
        static let lock = "lock_secs"
        static let noise = "noise"
        static let queueExpiry = "queue_expiry"
        static let wakeRelay = "wake_relay"
        static let wakeCover = "wake_cover"
    }

    nonisolated private static func name(of cover: CoverWakes) -> String {
        switch cover {
        case .off: return "OFF"
        case .low: return "LOW"
        case .high: return "HIGH"
        }
    }

    nonisolated private static func name(of expiry: QueueExpiry) -> String {
        switch expiry {
        case .relay: return "RELAY"
        case .week: return "WEEK"
        case .month: return "MONTH"
        }
    }

    nonisolated private static func readSettings(_ b: Backend) throws -> Settings {
        var s = Settings()
        s.relay = try b.preference(name: Pref.relay) ?? ""
        if let v = try b.preference(name: Pref.lock).flatMap(Int64.init), lockChoices.contains(v) { s.lockSecs = v }
        s.inactivityDays = try b.inactivityLimit()
        let stored = try b.preference(name: Pref.queueExpiry)
        s.queueExpiry = [QueueExpiry.relay, .week, .month].first { name(of: $0) == stored } ?? .relay
        s.noise = try b.preference(name: Pref.noise) == "1"
        s.wake = try b.wakeRelay() != nil
        s.wakeRelay = try b.preference(name: Pref.wakeRelay) ?? ""
        let cover = try b.preference(name: Pref.wakeCover)
        s.wakeCover = [CoverWakes.off, .low, .high].first { name(of: $0) == cover } ?? .off
        return s
    }

    /// Message affichable : jamais de détail technique ni de donnée.
    nonisolated public static func describe(_ error: Error) -> String {
        guard let e = CoreError(error) else {
            return error is DeviceSecretError ? "Clé de l'appareil indisponible." : "Erreur interne."
        }
        switch e {
        case .wrongCredentials: return "Phrase de passe incorrecte."
        case .vault: return "Coffre absent ou illisible."
        case .notFound: return "Élément introuvable."
        case .invalidInput: return "Saisie invalide."
        case .expired: return "Invitation expirée ou déjà utilisée."
        case .identityMismatch: return "L'identité ne correspond pas à l'invitation : connexion refusée."
        case .identityChanged: return "La clé de ce contact a changé : vérifiez-la avant d'envoyer."
        case .notReady: return "Le contact n'a pas encore répondu à l'invitation."
        case .network: return "Réseau Tor indisponible ; réessayez plus tard."
        case .relay: return "Le relais a refusé la demande."
        case .notAdmin: return "Réservé à l'administrateur."
        case .groupFull: return "Groupe complet."
        case .corrupted: return "Données locales corrompues."
        case .internal: return "Erreur interne."
        }
    }

    /// Comparaison en temps constant (longueurs publiques).
    nonisolated static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }
}
