// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import app.privatemessenger.ui.duration
import com.google.zxing.RGBLuminanceSource
import java.time.LocalDate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UnitTest {
    private fun roundTrip(bytes: ByteArray): ByteArray? {
        val m = Qr.encode(bytes, 400)
        val pixels = IntArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) 0xFF000000.toInt() else -1 }
        return Qr.decode(RGBLuminanceSource(m.width, m.height, pixels))
    }

    @Test
    fun qr_codes_carry_binary_data_unchanged() {
        val all = ByteArray(256) { it.toByte() }
        assertArrayEquals(all, roundTrip(all))
        val link = "pm1:Zm9vYmFy-_0123456789".toByteArray(Charsets.ISO_8859_1)
        assertArrayEquals(link, roundTrip(link))
    }

    @Test
    fun an_image_without_qr_code_decodes_to_nothing() {
        assertNull(Qr.decode(RGBLuminanceSource(100, 100, IntArray(100 * 100) { -1 })))
    }

    @Test
    fun an_old_security_patch_is_reported() {
        val today = LocalDate.of(2026, 12, 18)
        assertFalse(SecurityPatch.tooOld("2026-12-01", today))
        assertFalse(SecurityPatch.tooOld("2026-09-19", today))
        assertTrue(SecurityPatch.tooOld("2026-09-01", today))
        assertTrue(SecurityPatch.tooOld("", today))
        assertTrue(SecurityPatch.tooOld(null, today))
        assertTrue(SecurityPatch.tooOld("n'importe quoi", today))
    }

    @Test
    fun image_sample_size_bounds_the_largest_side() {
        assertEquals(1, Images.sampleSize(2048))
        assertEquals(2, Images.sampleSize(2049))
        assertEquals(8, Images.sampleSize(16_384))
    }

    @Test
    fun durations_are_readable() {
        assertEquals("5 min", duration(300))
        assertEquals("1 h", duration(3_600))
        assertEquals("1 j", duration(86_400))
        assertEquals("4 sem.", duration(2_419_200))
    }
}
