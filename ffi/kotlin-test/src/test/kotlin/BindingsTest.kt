// Scénario complet à travers les liaisons Kotlin générées par UniFFI (relais en mémoire, sans réseau) :
// c'est le code que l'application Android appellera.

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.InProcessRelay
import uniffi.pm_ffi.MessengerEvent
import uniffi.pm_ffi.MessengerException
import uniffi.pm_ffi.PrivateMessenger

private const val RELAY = "relais.test:5223"
private val DEVICE = ByteArray(32) { 7 }

class BindingsTest {
    private fun user(dir: String, relay: InProcessRelay) =
        PrivateMessenger.createInProcess(dir, "phrase".toByteArray(), DEVICE, relay)

    @Test
    fun conversationThroughTheKotlinBinding() {
        val relay = InProcessRelay()
        val aliceDir = Files.createTempDirectory("alice").toString()
        val alice = user(aliceDir, relay)
        val bob = user(Files.createTempDirectory("bob").toString(), relay)

        val link = alice.invite(RELAY)
        assertTrue(link.startsWith("pm://invite/"))
        val aliceForBob = bob.accept(link, RELAY, "Alice")
        val bobForAlice = (alice.poll().single() as MessengerEvent.ContactRequested).contact
        assertTrue(bob.poll().single() is MessengerEvent.ContactConnected)
        alice.poll()

        assertEquals(alice.safetyNumber(bobForAlice).digits, bob.safetyNumber(aliceForBob).digits)
        assertTrue(alice.verifyScanned(bobForAlice, bob.safetyNumber(aliceForBob).qr))

        val id = alice.sendText(bobForAlice, "bonjour depuis Kotlin", null)
        val received = bob.poll().single() as MessengerEvent.Message
        assertEquals(id, received.message.id)
        assertEquals(Content.Text("bonjour depuis Kotlin"), received.message.content)
        assertEquals(1, bob.history(aliceForBob).size)

        alice.close()
        assertFailsWith<MessengerException.WrongCredentials> {
            PrivateMessenger.openInProcess(aliceDir, "autre".toByteArray(), DEVICE, relay)
        }
        val again = PrivateMessenger.openInProcess(aliceDir, "phrase".toByteArray(), DEVICE, relay)
        assertTrue(again.contacts().single().verified)
        assertEquals("bonjour depuis Kotlin", (again.history(bobForAlice).single().content as Content.Text).text)
        println("Liaison Kotlin : conversation, vérification, historique et redémarrage OK")
    }
}
