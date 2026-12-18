// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import PmFFI

/// Le cœur Rust tel que l'application le voit ; les tests le remplacent par un faux cœur en mémoire.
public protocol Backend: PrivateMessengerProtocol {
    /// Ferme le coffre (le cœur réel est libéré quand sa dernière référence disparaît).
    func close()
}

extension PrivateMessenger: Backend {
    public func close() {}
}

/// Création, ouverture et vérification du compte local.
public protocol BackendFactory: AnyObject {
    /// Un compte existe sur cet appareil.
    func exists() -> Bool
    /// Crée le compte.
    func create(passphrase: Data) throws -> Backend
    /// Ouvre le compte.
    func open(passphrase: Data) throws -> Backend
    /// Vérifie la phrase de passe d'un coffre ouvert.
    func verify(_ backend: Backend, passphrase: Data) throws -> Bool
}

/// Cœur Rust réel : coffre et données Tor dans « Application Support », exclus des sauvegardes iCloud
/// et protégés par la protection de données « complète » (illisibles téléphone verrouillé).
public final class RustBackendFactory: BackendFactory {
    private let vault: URL
    private let tor: URL
    private let secrets: DeviceSecretStore

    public init(directory: URL, secrets: DeviceSecretStore) {
        vault = directory.appendingPathComponent("vault", isDirectory: true)
        tor = directory.appendingPathComponent("tor", isDirectory: true)
        self.secrets = secrets
    }

    public func exists() -> Bool { secrets.exists() }

    public func create(passphrase: Data) throws -> Backend {
        try? FileManager.default.removeItem(at: vault)
        try prepare(vault)
        try prepare(tor)
        var secret = try secrets.create()
        defer { secret.resetBytes(in: 0..<secret.count) }
        do {
            return try PrivateMessenger.create(
                vaultDir: vault.path, torDir: tor.path, passphrase: passphrase, deviceSecret: secret)
        } catch {
            secrets.delete()
            try? FileManager.default.removeItem(at: vault)
            throw error
        }
    }

    public func open(passphrase: Data) throws -> Backend {
        var secret = try secrets.load()
        defer { secret.resetBytes(in: 0..<secret.count) }
        return try PrivateMessenger.open(
            vaultDir: vault.path, torDir: tor.path, passphrase: passphrase, deviceSecret: secret)
    }

    public func verify(_ backend: Backend, passphrase: Data) throws -> Bool {
        var secret = try secrets.load()
        defer { secret.resetBytes(in: 0..<secret.count) }
        return try backend.verifyPassphrase(passphrase: passphrase, deviceSecret: secret)
    }

    private func prepare(_ dir: URL) throws {
        #if os(iOS)
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete])
        #else
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        #endif
        var url = dir
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
}
