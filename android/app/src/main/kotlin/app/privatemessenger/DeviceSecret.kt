// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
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
class DeviceSecretException(message: String) : Exception(message)

/**
 * Secret aléatoire chiffré (AES-256-GCM, fournisseur Android) par une clé du keystore matériel :
 * StrongBox si l'appareil en a une, sinon TEE. La clé n'est utilisable que téléphone déverrouillé et ne
 * sort jamais du matériel ; copier le fichier sur un autre appareil ne sert donc à rien.
 */
class KeystoreDeviceSecret(private val file: File) : DeviceSecretStore {
    override fun exists(): Boolean = file.isFile

    override fun create(): ByteArray {
        val secret = ByteArray(SECRET_LEN).also { SecureRandom().nextBytes(it) }
        deleteKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, generateKey())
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
        val bytes = file.readBytes()
        if (bytes.size != 1 + IV_LEN + SECRET_LEN + TAG_LEN || bytes[0] != VERSION) {
            throw DeviceSecretException("fichier altéré")
        }
        val key = keyStore().getKey(ALIAS, null) as? SecretKey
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
        deleteKey()
    }

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun deleteKey() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    private fun generateKey(): SecretKey =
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

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "pm_device_secret_wrap"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val SECRET_LEN = 32
        const val IV_LEN = 12
        const val TAG_LEN = 16
    }
}
