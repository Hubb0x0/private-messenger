//! Erreurs du cœur.
//!
//! Les messages sont volontairement génériques : ils ne contiennent ni chemin, ni secret, ni donnée
//! reçue, et ne permettent pas de savoir quel facteur d'authentification est erroné.

/// Erreur du cœur de la messagerie.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// L'identité d'un contact ne correspond pas à l'empreinte de son invitation (règle C11).
    #[error("identité du contact non conforme à l'invitation")]
    IdentityMismatch,
    /// Phrase de passe ou secret d'appareil incorrect (indistinguables à dessein).
    #[error("identifiants invalides")]
    WrongCredentials,
    /// Coffre plein : sa taille est fixe (module « coffre leurre »).
    #[error("coffre plein")]
    StorageFull,
    /// Un coffre existe déjà à cet emplacement.
    #[error("le coffre existe déjà")]
    AlreadyExists,
    /// Aucun coffre à cet emplacement.
    #[error("coffre introuvable")]
    NotFound,
    /// Paramètres de dérivation invalides, hors bornes ou en-tête de coffre corrompu.
    #[error("paramètres invalides")]
    InvalidParams,
    /// Contenu du coffre incohérent.
    #[error("données corrompues")]
    Corrupted,
    /// Erreur d'entrée/sortie (seul le type est conservé, jamais le chemin).
    #[error("erreur d'entrée/sortie ({0:?})")]
    Io(std::io::ErrorKind),
    /// Erreur du moteur de stockage (détails volontairement omis).
    #[error("erreur de stockage")]
    Storage,
    /// Échec d'une opération cryptographique ou du générateur aléatoire.
    #[error("erreur cryptographique")]
    Crypto,
    /// Message reçu mal formé ou hors bornes.
    #[error("message mal formé")]
    Malformed,
    /// Message impossible à déchiffrer (altéré, rejoué, clé inconnue…).
    #[error("déchiffrement impossible")]
    Decryption,
    /// Aucune session avec ce contact.
    #[error("aucune session")]
    NoSession,
    /// La clé d'identité d'un contact connu a changé : l'opération est refusée.
    #[error("la clé d'identité du contact a changé")]
    IdentityChanged,
    /// Aucun changement de clé d'identité en attente pour ce contact.
    #[error("aucun changement de clé en attente")]
    NoPendingChange,
    /// Relais injoignable (détails volontairement omis : ni adresse, ni cause réseau).
    #[error("relais injoignable")]
    Network,
    /// Le relais a refusé la commande (file inconnue, signature invalide, quota…).
    #[error("refusé par le relais")]
    Relay,
    /// Invitation expirée.
    #[error("invitation expirée")]
    Expired,
    /// La poignée de main avec ce contact n'est pas terminée.
    #[error("contact pas encore connecté")]
    NotReady,
    /// Opération de groupe réservée à l'administrateur.
    #[error("réservé à l'administrateur du groupe")]
    NotAdmin,
    /// Le groupe a atteint sa taille maximale.
    #[error("groupe complet")]
    GroupFull,
    /// Trop de photos ou de vocaux de groupe attendent encore leur départ : réessayer plus tard.
    #[error("trop d'envois en attente")]
    TooManyPending,
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotFound,
            std::io::ErrorKind::AlreadyExists => Error::AlreadyExists,
            kind => Error::Io(kind),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull => {
                Error::StorageFull
            }
            _ => Error::Storage,
        }
    }
}

/// Résultat du cœur.
pub type Result<T> = std::result::Result<T, Error>;

impl From<pm_proto::ProtoError> for Error {
    fn from(_: pm_proto::ProtoError) -> Self {
        Self::Malformed
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use rusqlite::ffi;

    #[test]
    fn only_a_full_database_is_reported_as_full() {
        let of = |code| Error::from(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
        assert!(matches!(of(ffi::SQLITE_FULL), Error::StorageFull));
        for code in [ffi::SQLITE_BUSY, ffi::SQLITE_CORRUPT, ffi::SQLITE_IOERR] {
            assert!(matches!(of(code), Error::Storage));
        }
    }
}
