// SPDX-License-Identifier: AGPL-3.0-only
import Foundation

/// Secret d'appareil (32 octets) combiné par le cœur à la phrase de passe pour ouvrir le coffre.
public protocol DeviceSecretStore: AnyObject {
    func exists() -> Bool
    /// Crée un secret neuf (l'appelant l'efface après usage).
    func create() throws -> Data
    /// Relit le secret (l'appelant l'efface après usage).
    func load() throws -> Data
    /// Détruit le secret (le coffre devient illisible).
    func delete()
}

/// Erreurs du trousseau ou de la Secure Enclave (jamais affichées en détail).
public enum DeviceSecretError: Error {
    case unavailable
    case corrupted
}

#if canImport(Security)
import Security

/// Secret aléatoire chiffré (ECIES P-256 + AES-GCM, fournis par le système) pour une clé de la Secure
/// Enclave, utilisable seulement téléphone déverrouillé, jamais exportable ni sauvegardée. Sur le
/// simulateur (sans Secure Enclave), clé ordinaire du trousseau « cet appareil seulement ».
public final class SecureEnclaveDeviceSecret: DeviceSecretStore {
    private let file: URL
    private static let tag = Data("app.privatemessenger.device-secret".utf8)
    private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    public init(file: URL) { self.file = file }

    public func exists() -> Bool { FileManager.default.fileExists(atPath: file.path) }

    public func create() throws -> Data {
        var secret = Data(count: 32)
        let status = secret.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard status == errSecSuccess else { throw DeviceSecretError.unavailable }
        deleteKey()
        guard let publicKey = SecKeyCopyPublicKey(try makeKey()) else { throw DeviceSecretError.unavailable }
        var error: Unmanaged<CFError>?
        guard let sealed = SecKeyCreateEncryptedData(publicKey, Self.algorithm, secret as CFData, &error) as Data?
        else { throw DeviceSecretError.unavailable }
        #if os(iOS)
        try sealed.write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try sealed.write(to: file, options: [.atomic])
        #endif
        var url = file
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        return secret
    }

    public func load() throws -> Data {
        let sealed = try Data(contentsOf: file)
        var error: Unmanaged<CFError>?
        guard let plain = SecKeyCreateDecryptedData(try findKey(), Self.algorithm, sealed as CFData, &error) as Data?,
              plain.count == 32
        else { throw DeviceSecretError.corrupted }
        return plain
    }

    public func delete() {
        try? FileManager.default.removeItem(at: file)
        deleteKey()
    }

    private func makeKey() throws -> SecKey {
        var privateAttributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: Self.tag,
        ]
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        #if targetEnvironment(simulator)
        privateAttributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #else
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &error)
        else { throw DeviceSecretError.unavailable }
        privateAttributes[kSecAttrAccessControl as String] = access
        attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif
        attributes[kSecPrivateKeyAttrs as String] = privateAttributes
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw DeviceSecretError.unavailable
        }
        return key
    }

    private func query() -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
    }

    private func findKey() throws -> SecKey {
        var q = query()
        q[kSecReturnRef as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let found = item,
              CFGetTypeID(found) == SecKeyGetTypeID()
        else { throw DeviceSecretError.unavailable }
        // Type vérifié juste avant.
        return found as! SecKey
    }

    private func deleteKey() {
        SecItemDelete(query() as CFDictionary)
    }
}
#endif
