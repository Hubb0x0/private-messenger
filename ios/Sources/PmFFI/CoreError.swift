// SPDX-License-Identifier: AGPL-3.0-only
// Pont public vers les erreurs du cœur : le type `MessengerError` généré par UniFFI est interne au module.
import Foundation

/// Erreur du cœur, sans aucun détail (ni chemin, ni adresse, ni donnée reçue).
public enum CoreError: Equatable, CaseIterable, Sendable {
    case wrongCredentials, vault, notFound, invalidInput, expired, identityMismatch, identityChanged
    case notReady, network, relay, notAdmin, groupFull, corrupted, `internal`

    /// Erreur du cœur correspondant à `error`, ou `nil` si elle vient d'ailleurs.
    public init?(_ error: Error) {
        guard let e = error as? MessengerError else { return nil }
        switch e {
        case .WrongCredentials: self = .wrongCredentials
        case .Vault: self = .vault
        case .NotFound: self = .notFound
        case .InvalidInput: self = .invalidInput
        case .Expired: self = .expired
        case .IdentityMismatch: self = .identityMismatch
        case .IdentityChanged: self = .identityChanged
        case .NotReady: self = .notReady
        case .Network: self = .network
        case .Relay: self = .relay
        case .NotAdmin: self = .notAdmin
        case .GroupFull: self = .groupFull
        case .Corrupted: self = .corrupted
        case .Internal: self = .internal
        }
    }

    /// L'erreur telle que la liaison la lèverait (pour les faux cœurs des tests).
    public var error: Error {
        switch self {
        case .wrongCredentials: return MessengerError.WrongCredentials
        case .vault: return MessengerError.Vault
        case .notFound: return MessengerError.NotFound
        case .invalidInput: return MessengerError.InvalidInput
        case .expired: return MessengerError.Expired
        case .identityMismatch: return MessengerError.IdentityMismatch
        case .identityChanged: return MessengerError.IdentityChanged
        case .notReady: return MessengerError.NotReady
        case .network: return MessengerError.Network
        case .relay: return MessengerError.Relay
        case .notAdmin: return MessengerError.NotAdmin
        case .groupFull: return MessengerError.GroupFull
        case .corrupted: return MessengerError.Corrupted
        case .internal: return MessengerError.Internal
        }
    }
}
