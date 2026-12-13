package me.pnsrc.firetunnel.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OpenFluxProfileTest {
    private val secret = "0123456789abcdef".repeat(4)

    @Test
    fun roundTripsHostAndKeyWithoutChangingKeyCase() {
        val decoded = OpenFluxProfile.decode(
            OpenFluxProfile.create("vpn.example.net:8445", secret.uppercase())!!.encode()
        )!!
        assertEquals("vpn.example.net:8445", decoded.endpoint)
        assertEquals(secret.uppercase(), decoded.key)
    }

    @Test
    fun acceptsOwnedYandexDocumentAloneOrAlongsideDirect() {
        val document = "https://docs.yandex.ru/edit/d/example_123"
        val profile = OpenFluxProfile.create("", secret, document)!!
        assertEquals(document, OpenFluxProfile.decode(profile.encode())!!.document)
        assertEquals("Yandex Docs", profile.displayTarget)
        assertEquals("host:8445", OpenFluxProfile.create("host:8445", secret, document)!!.endpoint)
        assertNull(OpenFluxProfile.create("", secret))
        assertNull(OpenFluxProfile.create("", secret, "https://docs.yandex.ru.attacker.example/edit/d/test"))
    }

    @Test
    fun rejectsMalformedPortsKeysAndProfileInjection() {
        assertNull(OpenFluxProfile.create("test:0", secret))
        assertNull(OpenFluxProfile.create("test:65536", secret))
        assertNull(OpenFluxProfile.create("host:123\nother:12", secret))
        assertNull(OpenFluxProfile.create("192.0.2.1:8445", "x".repeat(64)))
        assertNull(OpenFluxProfile.create("host:8445", secret.dropLast(1)))
        assertNull(OpenFluxProfile.decode("hostname = \"example.net\""))
        assertNull(OpenFluxProfile.decode(OpenFluxProfile.PREFIX + "host:12\n$secret\nextra"))
    }
}
