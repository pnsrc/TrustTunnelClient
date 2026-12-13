package me.pnsrc.firetunnel

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.openflux.bridge.mobile.Mobile
import me.pnsrc.firetunnel.data.OpenFluxProfile
import org.json.JSONArray
import org.json.JSONObject

/** The existing VPN service owns the lifecycle; the Go core owns OpenFlux framing. */
internal class OpenFluxConnection {
    private companion object { val engineLock = Any() }

    @Volatile private var canceled = false
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var txFailed = false

    fun cancel() {
        canceled = true
        runCatching { tun?.close() }
    }

    fun run(
        profile: OpenFluxProfile,
        establish: () -> ParcelFileDescriptor?,
        connected: (Boolean) -> Unit
    ) = synchronized(engineLock) {
        if (canceled) return@synchronized
        var sender: Thread? = null
        try {
            val transports = JSONArray()
            if (profile.endpoint.isNotEmpty()) {
                transports.put(JSONObject()
                    .put("name", "direct").put("type", "direct").put("priority", 100)
                    .put("params", JSONObject().put("dial", profile.endpoint)))
            }
            if (profile.document.isNotEmpty()) {
                transports.put(JSONObject()
                    .put("name", "yandex").put("type", "yandex").put("priority", 50)
                    .put("url", profile.document))
            }
            val error = Mobile.startSession(transports.toString(), profile.key)
            check(error.isNullOrEmpty()) { "OpenFlux could not start" }
            val deadline = SystemClock.elapsedRealtime() + 25_000
            while (!canceled && !Mobile.isConnected()) {
                check(SystemClock.elapsedRealtime() < deadline) { "OpenFlux exit did not respond" }
                Thread.sleep(100)
            }
            if (canceled) return
            val device = checkNotNull(establish()) { "Android did not create an OpenFlux interface" }
            tun = device
            if (canceled) return
            val fd = device.fileDescriptor
            // The TUN must be non-blocking so that disconnect never waits on outstanding packets.
            val flags = Os.fcntlInt(fd, OsConstants.F_GETFL, 0)
            Os.fcntlInt(fd, OsConstants.F_SETFL, flags or OsConstants.O_NONBLOCK)
            sender = Thread({
                val buf = ByteArray(1500)
                try {
                    while (!canceled && !Thread.currentThread().isInterrupted) {
                        val size = try { Os.read(fd, buf, 0, buf.size) } catch (e: ErrnoException) {
                            if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else throw e
                        }
                        if (size > 0) {
                            if (Mobile.isConnected()) Mobile.send(buf.copyOf(size))
                        } else {
                            Thread.sleep(10)
                        }
                    }
                } catch (_: Exception) {
                    if (!canceled && !Thread.currentThread().isInterrupted) txFailed = true
                }
            }, "openflux-tun-tx").also { it.start() }

            var ready = true
            connected(true)
            while (!canceled) {
                check(!txFailed) { "OpenFlux could not read from the Android tunnel" }
                val nextReady = Mobile.isConnected()
                if (ready != nextReady) {
                    ready = nextReady
                    connected(ready)
                }
                val packet = Mobile.readTimeout(200)
                if (packet == null || packet.isEmpty() || !ready || canceled) continue
                try {
                    Os.write(fd, packet, 0, packet.size)
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw e
                }
            }
        } finally {
            cancel()
            sender?.interrupt()
            runCatching { Mobile.stop() }
        }
    }
}
