// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import java.io.File
import uniffi.pm_ffi.CourierChannel
import uniffi.pm_ffi.PrivateMessenger
import uniffi.pm_ffi.PrivateMessengerInterface

/**
 * Le cœur Rust tel que l'interface le voit. L'application n'utilise que ce type : les tests le
 * remplacent par une implémentation en mémoire (la bibliothèque native n'existe que pour Android arm64).
 */
interface Backend : PrivateMessengerInterface, AutoCloseable

/** Création et ouverture du compte local (coffre SQLCipher ; le réseau est dans le facteur). */
interface BackendFactory {
    /** Un compte existe déjà sur cet appareil. */
    fun exists(): Boolean

    /** Crée le compte ; `passphrase` est effacée par l'appelant. */
    fun create(passphrase: ByteArray): Backend

    /** [create], avec un second coffre indépendant ouvert par [second] ; rend le premier. */
    fun createTwo(passphrase: ByteArray, second: ByteArray): Backend

    /** Ouvre le compte ; `passphrase` est effacée par l'appelant. */
    fun open(passphrase: ByteArray): Backend
}

/** Cœur Rust réel (liaison UniFFI) ; à la fermeture, la liaison au facteur est rompue. */
class RustBackend(private val inner: PrivateMessenger, private val courier: CourierControl) :
    Backend, PrivateMessengerInterface by inner {
    override fun close() {
        inner.close()
        courier.release()
    }
}

/**
 * Coffre dans `noBackupFilesDir` (jamais inclus dans une sauvegarde ni un transfert d'appareil) ;
 * secret d'appareil protégé par le keystore matériel. Le cœur ne parle au réseau que par le facteur.
 */
class RustBackendFactory(
    dir: File,
    private val secrets: DeviceSecretStore,
    private val courier: CourierControl,
) : BackendFactory {
    private val vault = File(dir, "vault")

    /**
     * Le secret d'appareil est écrit en premier et l'en-tête du coffre en dernier : sans en-tête, la création a été
     * interrompue et on peut recommencer. Un coffre de l'ancienne disposition compte aussi : jamais écrasé.
     */
    override fun exists(): Boolean = secrets.exists() && HEADERS.any { File(vault, it).isFile }

    override fun create(passphrase: ByteArray): Backend = make { secret, channel ->
        PrivateMessenger.create(vault.path, passphrase, secret, channel)
    }

    override fun createTwo(passphrase: ByteArray, second: ByteArray): Backend = make { secret, channel ->
        PrivateMessenger.createTwo(vault.path, passphrase, second, secret, channel)
    }

    private fun make(op: (ByteArray, CourierChannel) -> PrivateMessenger): Backend {
        // Un essai précédent interrompu ne doit pas bloquer la création.
        vault.deleteRecursively()
        vault.mkdirs()
        val secret = secrets.create()
        try {
            return RustBackend(op(secret, courier.channel()), courier)
        } catch (e: Exception) {
            courier.release()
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
            return RustBackend(PrivateMessenger.open(vault.path, passphrase, secret, courier.channel()), courier)
        } catch (e: Exception) {
            courier.release()
            throw e
        } finally {
            secret.fill(0)
        }
    }

    private companion object {
        /** `pm_core::slots::HEADER_FILE`, `pm_core::store::PARAMS_FILE`. */
        val HEADERS = listOf("vault.slots", "vault.params")
    }
}
