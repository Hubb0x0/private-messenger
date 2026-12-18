// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.graphics.Bitmap
import android.graphics.BitmapFactory

/** Décodage des images reçues (données d'un contact, donc non fiables). */
object Images {
    /** Plus grand côté décodé, en pixels. */
    const val MAX_SIDE = 2048

    /** Plus grand côté accepté dans l'en-tête de l'image. */
    const val MAX_DECLARED_SIDE = 16_384

    /**
     * Décode en réduisant l'image pour que son plus grand côté ne dépasse pas [MAX_SIDE] : une image de
     * 1 Mio peut déclarer des dimensions énormes (bombe de décompression) et épuiser la mémoire.
     * `null` si l'image est illisible ou ses dimensions aberrantes.
     */
    fun decodeBounded(data: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, 0, data.size, bounds)
        val side = maxOf(bounds.outWidth, bounds.outHeight)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0 || side > MAX_DECLARED_SIDE) return null
        return BitmapFactory.decodeByteArray(
            data,
            0,
            data.size,
            BitmapFactory.Options().apply { inSampleSize = sampleSize(side) },
        )
    }

    /** Puissance de deux qui ramène `side` à [MAX_SIDE] au plus. */
    fun sampleSize(side: Int): Int {
        var sample = 1
        while (side / sample > MAX_SIDE) sample *= 2
        return sample
    }
}
