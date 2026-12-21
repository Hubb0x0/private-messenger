// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Clés du keystore, une par époque du coffre : la seule partie qui touche le matériel (remplacée dans les tests). */
interface EpochKeys {
    /** Crée la clé de cette époque. */
    fun generate(epoch: Long): SecretKey

    /** Clé de cette époque, ou `null` si elle n'existe pas (ou plus). */
    fun get(epoch: Long): SecretKey?

    /** Détruit toutes les clés d'époque sauf celle-ci. */
    fun retainOnly(epoch: Long)

    /** Détruit toutes les clés d'époque. */
    fun deleteAll()
}

/** Ce que dit la comparaison entre l'époque du coffre et celle que l'appareil a retenue. */
enum class EpochVerdict {
    /** Rien d'anormal. */
    OK,

    /** Le coffre est plus ancien que ce que l'appareil a déjà vu : une ancienne copie a été remise. */
    OLD_COPY,

    /** La mémoire de l'appareil a disparu ou ne se lit plus (fichier supprimé, altéré, ou d'une époque dont la clé a été détruite). */
    MEMORY_LOST,
}

/**
 * Détection du retour à une ancienne copie du coffre (RT-14). Le coffre porte une **époque** qui avance à
 * chaque effacement volontaire et au plus une fois par jour ; l'appareil en garde une copie hors du
 * coffre, dans un fichier scellé (AES-256-GCM) par une clé du keystore **propre à cette époque**. Quand
 * l'époque avance, la clé précédente est détruite : remettre l'ancien coffre seul se voit (époque plus
 * petite), le remettre avec l'ancien fichier aussi (sa clé n'existe plus).
 *
 * Ce contrôle **avertit** et n'empêche jamais d'ouvrir : le secret d'appareil et le coffre n'en dépendent
 * pas. Limites : une copie faite depuis la dernière avance d'époque est acceptée ; quelqu'un qui peut
 * aussi remettre l'ancien contenu du keystore n'est pas détecté.
 */
class EpochGuard(private val file: File, private val keys: EpochKeys) {
    /** Époque retenue par l'appareil, ou `null` si le fichier est absent ou illisible. */
    fun deviceEpoch(): Long? {
        val bytes = try {
            file.readBytes()
        } catch (e: java.io.IOException) {
            return null
        }
        if (bytes.size != LEN || bytes[0] != VERSION) return null
        val epoch = ByteBuffer.wrap(bytes, 1, EPOCH_LEN).long
        if (epoch < 0) return null
        return try {
            val key = keys.get(epoch) ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_LEN * 8, bytes, 1 + EPOCH_LEN, IV_LEN))
            cipher.updateAAD(bytes, 0, 1 + EPOCH_LEN)
            val plain = cipher.doFinal(bytes, 1 + EPOCH_LEN + IV_LEN, EPOCH_LEN + TAG_LEN)
            if (plain.contentEquals(bytes.copyOfRange(1, 1 + EPOCH_LEN))) epoch else null
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: ProviderException) {
            null
        }
    }

    /** Compare l'époque lue dans le coffre ouvert à celle de l'appareil. */
    fun check(vault: Long): EpochVerdict {
        val device = deviceEpoch()
        return when {
            // Première ouverture (ou coffre d'avant cette protection) : rien à comparer.
            device == null && vault == 0L && !file.exists() -> EpochVerdict.OK
            device == null -> EpochVerdict.MEMORY_LOST
            vault < device -> EpochVerdict.OLD_COPY
            else -> EpochVerdict.OK
        }
    }

    /**
     * Retient `epoch` si elle dépasse celle de l'appareil : nouvelle clé, nouveau fichier, puis
     * destruction des clés précédentes. Renvoie `false` si le keystore ou le disque a refusé (rien n'a
     * alors changé) ; un arrêt brutal en cours de route laisse l'ancien état ou le nouveau, jamais un
     * mélange illisible.
     */
    fun record(epoch: Long): Boolean {
        val device = deviceEpoch()
        if (epoch < 0 || (device != null && epoch <= device)) return device != null
        try {
            val key = keys.generate(epoch)
            val header = ByteBuffer.allocate(1 + EPOCH_LEN).put(VERSION).putLong(epoch).array()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            if (iv.size != IV_LEN) return false
            cipher.updateAAD(header)
            val sealed = cipher.doFinal(header, 1, EPOCH_LEN)
            val tmp = File(file.path + ".tmp")
            tmp.writeBytes(header + iv + sealed)
            if (!tmp.renameTo(file)) {
                tmp.delete()
                return false
            }
            keys.retainOnly(epoch)
            return true
        } catch (e: GeneralSecurityException) {
            return false
        } catch (e: ProviderException) {
            return false
        } catch (e: java.io.IOException) {
            return false
        }
    }

    /** Oublie tout (création d'un nouveau compte). */
    fun reset() {
        file.delete()
        keys.deleteAll()
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val EPOCH_LEN = 8
        const val IV_LEN = 12
        const val TAG_LEN = 16
        const val LEN = 1 + EPOCH_LEN + IV_LEN + EPOCH_LEN + TAG_LEN
    }
}

/** Clés AES-256-GCM du keystore Android (StrongBox, sinon TEE), une par époque. */
object AndroidEpochKeys : EpochKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private const val PREFIX = "pm_vault_epoch_"

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun get(epoch: Long): SecretKey? = keyStore().getKey(PREFIX + epoch, null) as? SecretKey

    override fun retainOnly(epoch: Long) {
        val ks = keyStore()
        for (alias in ks.aliases().toList()) {
            if (alias.startsWith(PREFIX) && alias != PREFIX + epoch) ks.deleteEntry(alias)
        }
    }

    override fun deleteAll() = retainOnly(-1)

    override fun generate(epoch: Long): SecretKey =
        try {
            generateKey(epoch, strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generateKey(epoch, strongBox = false)
        }

    private fun generateKey(epoch: Long, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            PREFIX + epoch,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(spec)
        return generator.generateKey()
    }
}
