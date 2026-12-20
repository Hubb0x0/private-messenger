// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import androidx.test.core.app.ApplicationProvider
import app.privatemessenger.ui.duration
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Textes lus dans les ressources, hors de Compose, en français et en anglais. */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class TextsTest {
    private val texts get() = ApplicationProvider.getApplicationContext<TestApplication>().model.texts

    @Test
    fun durations_are_readable() {
        assertEquals("5 min", duration(texts, 300))
        assertEquals("1 h", duration(texts, 3_600))
        assertEquals("1 j", duration(texts, 86_400))
        assertEquals("4 sem.", duration(texts, 2_419_200))
    }

    @Test
    @Config(qualifiers = "en")
    fun texts_outside_the_screens_follow_the_language() {
        assertEquals("4 wk", duration(texts, 2_419_200))
        assertEquals("1 d", duration(texts, 86_400))
        assertEquals("Private Messenger", texts.get(R.string.app_name))
        assertEquals("At most 16 relays.", texts.get(R.string.error_too_many_relays, AppModel.MAX_RELAYS))
        assertEquals("Wrong passphrase.", AppModel.describe(texts, uniffi.pm_ffi.MessengerException.WrongCredentials()))
        assertTrue(AppModel.describe(texts, ScreenLockRequiredException()).contains("screen lock"))
    }
}

/**
 * Les deux fichiers de textes (anglais par défaut, français) restent alignés : mêmes clés, mêmes
 * paramètres pour chaque clé, aucun texte vide. Test sans Android : il lit les fichiers du dépôt.
 */
class StringsFileTest {
    private fun load(dir: String): Map<String, String> {
        val file = File("src/main/res/$dir/strings.xml")
        assertTrue("fichier absent : ${file.absolutePath}", file.isFile)
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).getElementsByTagName("string")
        val out = LinkedHashMap<String, String>()
        for (i in 0 until nodes.length) {
            val name = nodes.item(i).attributes.getNamedItem("name").nodeValue
            assertFalse("clé en double dans $dir : $name", name in out)
            out[name] = nodes.item(i).textContent
        }
        return out
    }

    /** Paramètres d'un texte (`%1$s`, `%2$d`…) ; tout autre `%` doit être écrit `%%`. */
    private fun placeholders(key: String, value: String): Set<String> {
        val found = PLACEHOLDER.findAll(value).map { it.value }.toSet()
        val rest = PLACEHOLDER.replace(value, "").replace("%%", "")
        assertFalse("« % » ni paramètre numéroté ni « %% » dans $key", '%' in rest)
        return found
    }

    @Test
    fun both_languages_have_the_same_keys_and_parameters_and_no_empty_text() {
        val english = load("values")
        val french = load("values-fr")
        assertTrue(english.size > 200)
        assertEquals(english.keys, french.keys)
        for ((key, value) in english) {
            val other = french.getValue(key)
            assertTrue("texte anglais vide : $key", value.isNotBlank())
            assertTrue("texte français vide : $key", other.isNotBlank())
            assertEquals("paramètres différents : $key", placeholders(key, value), placeholders(key, other))
        }
        assertEquals("Private Messenger", english["app_name"])
        assertEquals("Messagerie privée", french["app_name"])
    }

    private companion object {
        val PLACEHOLDER = Regex("""%\d+\$[sd]""")
    }
}
