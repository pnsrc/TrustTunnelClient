package me.pnsrc.firetunnel.data

/** FireTunnel's OpenFlux profile; not a TrustTunnel TOML or generic OpenFlux link. */
internal class OpenFluxProfile private constructor(val endpoint: String, val key: String, val document: String) {
    fun encode(): String = "$PREFIX$endpoint\n$key\n$document"
    val displayTarget: String get() = endpoint.ifEmpty { "Yandex Docs" }

    companion object {
        const val PREFIX = "firetunnel-openflux-direct-v1\n"
        private val endpointPattern = Regex("[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:([0-9]{1,5})")
        private val keyPattern = Regex("[0-9a-fA-F]{64}")
        private val documentPattern = Regex("https://docs\\.yandex\\.ru/edit/d/[A-Za-z0-9_-]{1,256}")

        fun create(endpoint: String, key: String, document: String = ""): OpenFluxProfile? {
            val server = endpoint.trim()
            val secret = key.trim()
            val port = endpointPattern.matchEntire(server)?.groupValues?.get(1)?.toIntOrNull()
            val doc = document.trim()
            if (server.isEmpty() && doc.isEmpty()) return null
            if (server.isNotEmpty() && (port == null || port !in 1..65535)) return null
            if (doc.isNotEmpty() && !documentPattern.matches(doc)) return null
            if (!keyPattern.matches(secret)) return null
            return OpenFluxProfile(server, secret, doc)
        }

        fun decode(encoded: String): OpenFluxProfile? {
            if (!encoded.startsWith(PREFIX)) return null
            val parts = encoded.removePrefix(PREFIX).split('\n')
            if (parts.size !in 2..3) return null
            return create(parts[0], parts[1], parts.getOrElse(2) { "" })
        }
    }
}
