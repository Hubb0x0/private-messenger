// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Secret d'appareil (32 octets) combiné par le cœur à la phrase de passe pour ouvrir le coffre. */
interface DeviceSecretStore {
    /** Le secret a été créé. */
    fun exists(): Boolean

    /** Crée un secret neuf ; l'appelant l'efface après usage. */
    fun create(): ByteArray

    /** Relit le secret ; l'appelant l'efface après usage. */
    fun load(): ByteArray

    /** Détruit le secret (le coffre devient illisible). */
    fun delete()
}

/** Erreur du keystore : clé absente ou fichier altéré. */
open class DeviceSecretException(message: String) : Exception(message)

/**
 * Le keystore a refusé de créer la clé et le téléphone n'a aucun verrouillage d'écran sûr (code, schéma
 * ou mot de passe). Jusqu'à Android 14, une clé « utilisable seulement téléphone déverrouillé » ne peut
 * pas être créée sans verrouillage d'écran. L'application ne retire pas cette exigence : elle demande à
 * l'utilisateur de définir un verrouillage (défaut révélé par les essais sur émulateur, voir DECISIONS.md).
 */
class ScreenLockRequiredException : DeviceSecretException("verrouillage d'écran absent")

/** Le coffre existe, mais le verrouillage d'écran du téléphone a été retiré depuis sa création. */
class ScreenLockRemovedException : DeviceSecretException("verrouillage d'écran retiré")

/** Clé d'enveloppe du keystore : la seule partie qui touche le matériel (remplacée dans les tests). */
interface WrapKeys {
    /** Crée la clé (remplace l'ancienne). */
    fun generate(): SecretKey

    /** Clé existante, ou `null`. */
    fun get(): SecretKey?

    /** Détruit la clé. */
    fun delete()
}

/**
 * Secret aléatoire chiffré (AES-256-GCM, fournisseur Android) par une clé du keystore matériel :
 * StrongBox si l'appareil en a une, sinon TEE. La clé n'est utilisable que téléphone déverrouillé et ne
 * sort jamais du matériel ; copier le fichier sur un autre appareil ne sert donc à rien.
 */
class KeystoreDeviceSecret(
    private val file: File,
    private val deviceSecure: () -> Boolean,
    private val keys: WrapKeys = AndroidWrapKeys,
) : DeviceSecretStore {
    override fun exists(): Boolean = file.isFile

    override fun create(): ByteArray {
        // Exigé sur toutes les versions d'Android (décision du propriétaire) : sans verrouillage
        // d'écran, la clé du keystore ne protège rien contre qui tient le téléphone. Android 15 et
        // plus laisseraient créer la clé ; on refuse avant même de la demander.
        if (!deviceSecure()) throw ScreenLockRequiredException()
        val secret = ByteArray(SECRET_LEN).also { SecureRandom().nextBytes(it) }
        keys.delete()
        val key = try {
            keys.generate()
        } catch (e: ProviderException) {
            secret.fill(0)
            // Aucun repli vers une clé moins protégée : on explique quoi faire, ou on échoue.
            throw if (deviceSecure()) DeviceSecretException("création de clé refusée") else ScreenLockRequiredException()
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "IV inattendu" }
        val sealed = cipher.doFinal(secret)
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(byteArrayOf(VERSION) + iv + sealed)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw DeviceSecretException("écriture impossible")
        }
        return secret
    }

    override fun load(): ByteArray {
        // Verrouillage d'écran retiré depuis la création : le coffre ne s'ouvre pas tant qu'il n'y en
        // a pas un (la clé peut aussi avoir été détruite par Android : à vérifier sur appareil).
        if (!deviceSecure()) throw ScreenLockRemovedException()
        val bytes = file.readBytes()
        if (bytes.size != 1 + IV_LEN + SECRET_LEN + TAG_LEN || bytes[0] != VERSION) {
            throw DeviceSecretException("fichier altéré")
        }
        val key = keys.get()
            ?: throw DeviceSecretException("clé du keystore absente")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(TAG_LEN * 8, bytes, 1, IV_LEN),
        )
        return cipher.doFinal(bytes, 1 + IV_LEN, SECRET_LEN + TAG_LEN)
    }

    override fun delete() {
        file.delete()
        keys.delete()
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val SECRET_LEN = 32
        const val IV_LEN = 12
        const val TAG_LEN = 16
    }
}

/** Clé AES-256-GCM du keystore Android (StrongBox, sinon TEE), utilisable seulement téléphone déverrouillé. */
object AndroidWrapKeys : WrapKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "pm_device_secret_wrap"

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun get(): SecretKey? = keyStore().getKey(ALIAS, null) as? SecretKey

    override fun delete() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    override fun generate(): SecretKey =
        try {
            generateKey(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generateKey(strongBox = false)
        }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(spec)
        return generator.generateKey()
    }
}
