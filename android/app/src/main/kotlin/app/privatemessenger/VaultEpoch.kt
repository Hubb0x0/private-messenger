// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Clés du keystore de la mémoire d'époque, chacune sous un nom tiré au sort (remplacées dans les tests). */
interface EpochKeys {
    /** Crée la clé de ce nom. */
    fun generate(name: String): SecretKey

    /** Clé de ce nom, ou `null` si elle n'existe pas (ou plus). */
    fun get(name: String): SecretKey?

    /** Détruit toutes ces clés sauf celle-ci. */
    fun retainOnly(name: String)

    /** Détruit toutes ces clés. */
    fun deleteAll()
}

/** Ce que la mémoire de l'appareil doit savoir du coffre ouvert. */
interface EpochVault {
    /** Emplacement du coffre (0 ou 1). */
    val slot: Int

    /** Époque du coffre. */
    val epoch: Long

    /** Faux à la toute première ouverture : l'appareil n'a encore rien pu retenir. */
    val noted: Boolean

    /** Époque scellée par la clé du coffre ([EpochGuard.ENTRY_LEN] octets). */
    fun entry(): ByteArray

    /** Époque d'une entrée scellée par ce coffre ; `null` pour toute autre. */
    fun read(entry: ByteArray): Long?
}

/** Le coffre ouvert, vu par [EpochGuard]. */
class OpenEpochVault(private val b: Backend) : EpochVault {
    override val slot get() = b.slot().toInt()
    override val epoch get() = b.vaultEpoch().toLong()
    override val noted get() = b.epochNoted()
    override fun entry() = b.epochEntry()
    override fun read(entry: ByteArray) = b.readEpochEntry(entry)?.toLong()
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
 * coffre, dans un fichier scellé (AES-256-GCM) par une clé du keystore qui change à chaque écriture ; la
 * précédente est détruite : remettre l'ancien coffre seul se voit (époque plus petite), le remettre avec
 * l'ancien fichier aussi (sa clé n'existe plus).
 *
 * Le fichier a **toujours deux entrées**, une par emplacement (module « coffre leurre »). Chacune est
 * scellée en plus par la clé de son coffre ; celle d'un coffre jamais ouvert est faite d'octets aléatoires.
 * Même avec la clé du keystore, on ne peut donc pas dire si l'autre emplacement sert.
 *
 * Ce contrôle **avertit** et n'empêche jamais d'ouvrir : le secret d'appareil et le coffre n'en dépendent
 * pas. Limites : une copie faite depuis la dernière avance d'époque est acceptée ; quelqu'un qui peut
 * aussi remettre l'ancien contenu du keystore n'est pas détecté.
 */
class EpochGuard(private val file: File, private val keys: EpochKeys) {
    /** Les deux entrées, ou `null` si le fichier est absent ou illisible. */
    private fun entries(): ByteArray? {
        val bytes = try {
            file.readBytes()
        } catch (e: java.io.IOException) {
            return null
        }
        if (bytes.size != LEN || bytes[0] != VERSION) return null
        return try {
            val key = keys.get(name(bytes)) ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_LEN * 8, bytes, HEADER_LEN, IV_LEN))
            cipher.updateAAD(bytes, 0, HEADER_LEN)
            cipher.doFinal(bytes, HEADER_LEN + IV_LEN, PLAIN_LEN + TAG_LEN)
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: ProviderException) {
            null
        }
    }

    /** Époque retenue pour ce coffre, ou `null` si l'appareil n'en a pas (ou plus). */
    fun deviceEpoch(vault: EpochVault): Long? {
        val at = vault.slot * ENTRY_LEN
        return entries()?.let { vault.read(it.copyOfRange(at, at + ENTRY_LEN)) }
    }

    /** Compare l'époque du coffre ouvert à celle de l'appareil. */
    fun check(vault: EpochVault): EpochVerdict {
        val device = deviceEpoch(vault)
        return when {
            device == null && !vault.noted -> EpochVerdict.OK
            device == null -> EpochVerdict.MEMORY_LOST
            vault.epoch < device -> EpochVerdict.OLD_COPY
            else -> EpochVerdict.OK
        }
    }

    /**
     * Retient l'époque du coffre, sauf si l'appareil en a vu une plus grande : nouvelle clé, nouveau fichier, puis
     * destruction de la clé précédente. Le fichier est réécrit à **chaque** ouverture, même quand l'époque n'a pas
     * avancé, et sa date est neutralisée : écrit seulement aux avances, il gardait la date de l'autre coffre (RT-36). L'entrée de l'autre emplacement est gardée telle quelle. Renvoie
     * `false` si le keystore ou le disque a refusé (rien n'a alors changé) ; un arrêt brutal en cours de
     * route laisse l'ancien état ou le nouveau, jamais un mélange illisible.
     */
    fun record(vault: EpochVault): Boolean {
        val device = deviceEpoch(vault)
        if (device != null && vault.epoch < device) return true
        try {
            val plain = entries() ?: random(PLAIN_LEN)
            vault.entry().copyInto(plain, vault.slot * ENTRY_LEN)
            val header = byteArrayOf(VERSION) + random(NAME_LEN)
            val key = keys.generate(name(header))
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            if (iv.size != IV_LEN) return false
            cipher.updateAAD(header)
            val sealed = cipher.doFinal(plain)
            val tmp = File(file.path + ".tmp")
            tmp.writeBytes(header + iv + sealed)
            if (!tmp.renameTo(file)) {
                tmp.delete()
                return false
            }
            file.setLastModified(0)
            keys.retainOnly(name(header))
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

    companion object {
        /** Taille de l'entrée d'un coffre (`pm_core::slots::EPOCH_ENTRY`). */
        const val ENTRY_LEN = 48
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 2
        private const val NAME_LEN = 16
        private const val HEADER_LEN = 1 + NAME_LEN
        private const val IV_LEN = 12
        private const val TAG_LEN = 16
        private const val PLAIN_LEN = 2 * ENTRY_LEN
        private const val LEN = HEADER_LEN + IV_LEN + PLAIN_LEN + TAG_LEN

        private fun random(len: Int) = ByteArray(len).also { SecureRandom().nextBytes(it) }

        private fun name(file: ByteArray): String =
            file.copyOfRange(1, HEADER_LEN).joinToString("") { "%02x".format(it) }
    }
}

/** Clés AES-256-GCM du keystore Android (StrongBox, sinon TEE), sous des noms tirés au sort. */
object AndroidEpochKeys : EpochKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private const val PREFIX = "pm_vault_epoch_"

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun get(name: String): SecretKey? = keyStore().getKey(PREFIX + name, null) as? SecretKey

    override fun retainOnly(name: String) {
        val ks = keyStore()
        for (alias in ks.aliases().toList()) {
            if (alias.startsWith(PREFIX) && alias != PREFIX + name) ks.deleteEntry(alias)
        }
    }

    override fun deleteAll() = retainOnly("")

    override fun generate(name: String): SecretKey =
        try {
            generateKey(name, strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generateKey(name, strongBox = false)
        }

    private fun generateKey(name: String, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            PREFIX + name,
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
