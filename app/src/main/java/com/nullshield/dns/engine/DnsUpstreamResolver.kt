package com.nullshield.dns.engine

import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.UpstreamPreset
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class UpstreamResolution(
    val response: ByteArray,
    val usedFallback: Boolean
)

/**
 * High-speed pure JDK upstream DNS resolver:
 * - DoH (RFC 8484) with genuine HTTP/TLS Keep-Alive connection reuse (no forced disconnect).
 * - DoT (RFC 7858) with lock-free concurrent TLS socket pool (up to 4 parallel sockets).
 * - Plain UDP/53 with socket VPN protection.
 * - Instant connection reset on Wi-Fi <-> Cellular handoff.
 */
class DnsUpstreamResolver(
    private val protectDatagram: (DatagramSocket) -> Boolean = { true }
) {
    private data class PooledDotSocket(
        val key: String,
        val socket: SSLSocket,
        val generation: Long,
        @Volatile var lastUsedMs: Long
    )

    private val dotPool = ConcurrentLinkedDeque<PooledDotSocket>()
    private val poolGeneration = AtomicLong(1L)

    fun resolveWithFallback(
        queryPacket: ByteArray,
        primary: UpstreamPreset,
        fallback: UpstreamPreset?
    ): UpstreamResolution? {
        val primaryResp = resolve(queryPacket, primary)
        if (primaryResp != null) {
            return UpstreamResolution(primaryResp, usedFallback = false)
        }
        if (fallback != null) {
            val fallbackResp = resolve(queryPacket, fallback)
            if (fallbackResp != null) {
                return UpstreamResolution(fallbackResp, usedFallback = true)
            }
        }
        return null
    }

    fun resolve(queryPacket: ByteArray, upstream: UpstreamPreset): ByteArray? {
        return when (upstream.protocol) {
            DnsProtocol.DOH -> resolveDoh(queryPacket, upstream.endpoint)
            DnsProtocol.DOT -> resolveDot(queryPacket, upstream.endpoint, upstream.tlsHost, upstream.port)
            DnsProtocol.UDP -> resolveUdp(queryPacket, upstream.endpoint, upstream.port)
        }
    }

    /**
     * Immediately invalidates and closes all pooled DoT TLS sockets on network changes.
     */
    fun resetConnections() {
        poolGeneration.incrementAndGet()
        while (true) {
            val entry = dotPool.pollFirst() ?: break
            closeQuietly(entry.socket)
        }
    }

    private fun resolveDoh(queryPacket: ByteArray, urlStr: String): ByteArray? {
        return try {
            val url = URL(urlStr)
            val conn = (url.openConnection() as HttpsURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 3200
                readTimeout = 3200
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setRequestProperty("Connection", "keep-alive")
                setRequestProperty("User-Agent", "NullShield/2.0")
                setFixedLengthStreamingMode(queryPacket.size)
            }
            conn.outputStream.use { os ->
                os.write(queryPacket)
                os.flush()
            }
            val code = conn.responseCode
            if (code == 200) {
                // Closing inputStream without calling conn.disconnect() allows JDK HTTP keep-alive reuse!
                conn.inputStream.use { it.readBytes() }.takeIf { it.size >= 12 }
            } else {
                // Drain error stream so the underlying socket can still be returned to the keep-alive pool
                runCatching { conn.errorStream?.use { it.readBytes() } }
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveDot(
        queryPacket: ByteArray,
        hostOrIp: String,
        tlsHost: String,
        port: Int
    ): ByteArray? {
        val effectivePort = if (port in 1..65535) port else 853
        val sniHost = tlsHost.ifBlank { hostOrIp }
        val key = "$hostOrIp:$effectivePort:$sniHost"

        repeat(2) {
            val gen = poolGeneration.get()
            var pooled = borrowDotSocket(key, gen)
            val isFresh = pooled == null
            if (pooled == null) {
                pooled = openDotSocket(key, hostOrIp, sniHost, effectivePort, gen) ?: return null
            }

            try {
                val sock = pooled.socket
                val out = DataOutputStream(sock.outputStream)
                val input = DataInputStream(sock.inputStream)
                out.writeShort(queryPacket.size)
                out.write(queryPacket)
                out.flush()

                val respLen = input.readUnsignedShort()
                if (respLen in 12..65535) {
                    val buf = ByteArray(respLen)
                    input.readFully(buf)
                    returnDotSocket(pooled)
                    return buf
                } else {
                    closeQuietly(sock)
                }
            } catch (_: Exception) {
                closeQuietly(pooled.socket)
                if (isFresh) return null
            }
        }
        return null
    }

    private fun borrowDotSocket(key: String, currentGen: Long): PooledDotSocket? {
        val now = System.currentTimeMillis()
        while (true) {
            val candidate = dotPool.pollFirst() ?: return null
            val valid = candidate.key == key &&
                candidate.generation == currentGen &&
                !candidate.socket.isClosed &&
                candidate.socket.isConnected &&
                (now - candidate.lastUsedMs) < DOT_IDLE_TTL_MS
            if (valid) return candidate
            closeQuietly(candidate.socket)
        }
    }

    private fun returnDotSocket(entry: PooledDotSocket) {
        if (entry.generation != poolGeneration.get() || entry.socket.isClosed || !entry.socket.isConnected) {
            closeQuietly(entry.socket)
            return
        }
        entry.lastUsedMs = System.currentTimeMillis()
        if (dotPool.size < MAX_DOT_POOL_SIZE) {
            dotPool.offerFirst(entry)
        } else {
            closeQuietly(entry.socket)
        }
    }

    private fun openDotSocket(
        key: String,
        hostOrIp: String,
        sniHost: String,
        port: Int,
        generation: Long
    ): PooledDotSocket? {
        var ssl: SSLSocket? = null
        return try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = factory.createSocket() as SSLSocket
            val params = ssl.sslParameters
            if (sniHost.isNotBlank() && !isIpAddress(sniHost)) {
                params.serverNames = listOf(SNIHostName(sniHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
            }
            ssl.sslParameters = params
            ssl.tcpNoDelay = true
            ssl.connect(InetSocketAddress(hostOrIp, port), 3500)
            ssl.soTimeout = 3500
            ssl.startHandshake()
            PooledDotSocket(key, ssl, generation, System.currentTimeMillis())
        } catch (_: Exception) {
            closeQuietly(ssl)
            null
        }
    }

    private fun resolveUdp(queryPacket: ByteArray, host: String, port: Int): ByteArray? {
        val effectivePort = if (port in 1..65535) port else 53
        repeat(2) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                protectDatagram(socket)
                socket.soTimeout = 2500
                val addr = InetAddress.getByName(host)
                val req = DatagramPacket(queryPacket, queryPacket.size, addr, effectivePort)
                socket.send(req)

                val recvBuf = ByteArray(4096)
                val resp = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(resp)
                if (resp.length >= 12) {
                    return recvBuf.copyOf(resp.length)
                }
            } catch (_: Exception) {
            } finally {
                socket?.close()
            }
        }
        return null
    }

    fun close() {
        resetConnections()
    }

    private fun closeQuietly(sock: SSLSocket?) {
        try {
            sock?.close()
        } catch (_: Exception) {
        }
    }

    private fun isIpAddress(s: String): Boolean {
        return s.contains(':') || s.all { it.isDigit() || it == '.' }
    }

    companion object {
        private const val MAX_DOT_POOL_SIZE = 4
        private const val DOT_IDLE_TTL_MS = 45_000L
    }
}
