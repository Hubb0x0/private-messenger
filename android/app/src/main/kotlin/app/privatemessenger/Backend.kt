// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import java.io.File
import uniffi.pm_ffi.PrivateMessenger
import uniffi.pm_ffi.PrivateMessengerInterface

/**
 * Le cœur Rust tel que l'interface le voit. L'application n'utilise que ce type : les tests le
 * remplacent par une implémentation en mémoire (la bibliothèque native n'existe que pour Android arm64).
 */
interface Backend : PrivateMessengerInterface, AutoCloseable

/** Création et ouverture du compte local (coffre SQLCipher + Tor). */
interface BackendFactory {
    /** Un compte existe déjà sur cet appareil. */
    fun exists(): Boolean

    /** Crée le compte ; `passphrase` est effacée par l'appelant. */
    fun create(passphrase: ByteArray): Backend

    /** Ouvre le compte ; `passphrase` est effacée par l'appelant. */
    fun open(passphrase: ByteArray): Backend

    /** Vérifie la phrase de passe d'un coffre resté ouvert (sans rouvrir Tor). */
    fun verify(backend: Backend, passphrase: ByteArray): Boolean
}

/** Cœur Rust réel (liaison UniFFI). */
class RustBackend(private val inner: PrivateMessenger) :
    Backend, PrivateMessengerInterface by inner {
    override fun close() = inner.close()
}

/**
 * Coffre dans `noBackupFilesDir` (jamais inclus dans une sauvegarde ni un transfert d'appareil) ;
 * secret d'appareil protégé par le keystore matériel.
 */
class RustBackendFactory(dir: File, private val secrets: DeviceSecretStore) : BackendFactory {
    private val vault = File(dir, "vault")
    private val tor = File(dir, "tor")

    override fun exists(): Boolean = secrets.exists()

    override fun create(passphrase: ByteArray): Backend {
        // Un essai précédent interrompu ne doit pas bloquer la création.
        vault.deleteRecursively()
        vault.mkdirs()
        tor.mkdirs()
        val secret = secrets.create()
        try {
            return RustBackend(PrivateMessenger.create(vault.path, tor.path, passphrase, secret))
        } catch (e: Exception) {
            secrets.delete()
            vault.deleteRecursively()
            throw e
        } finally {
            secret.fill(0)
        }
    }

    override fun open(passphrase: ByteArray): Backend {
        val secret = secrets.load()
        try {
            return RustBackend(PrivateMessenger.open(vault.path, tor.path, passphrase, secret))
        } finally {
            secret.fill(0)
        }
    }

    override fun verify(backend: Backend, passphrase: ByteArray): Boolean {
        val secret = secrets.load()
        try {
            return backend.verifyPassphrase(passphrase, secret)
        } finally {
            secret.fill(0)
        }
    }
}
