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
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class UpstreamResolution(
    val response: ByteArray,
    val usedFallback: Boolean
)

/**
 * Pure JDK upstream DNS resolver supporting DoH (RFC 8484), DoT (RFC 7858), UDP/53,
 * automatic Fallback DNS, and instant socket reset on network handoff.
 */
class DnsUpstreamResolver(
    private val protectDatagram: (DatagramSocket) -> Boolean = { true }
) {
    private val dotLock = Any()
    private var dotSocket: SSLSocket? = null
    private var dotEndpointKey: String = ""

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
     * Immediately drops pooled DoT TLS sockets on Wi-Fi <-> Cellular network changes
     * so queries reconnect instantly instead of waiting for a 4s read timeout.
     */
    fun resetConnections() {
        synchronized(dotLock) {
            closeDotLocked()
        }
    }

    private fun resolveDoh(queryPacket: ByteArray, urlStr: String): ByteArray? {
        var conn: HttpsURLConnection? = null
        return try {
            val url = URL(urlStr)
            conn = (url.openConnection() as HttpsURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 3500
                readTimeout = 3500
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setRequestProperty("User-Agent", "NullShield/1.3")
                setFixedLengthStreamingMode(queryPacket.size)
            }
            conn.outputStream.use { os ->
                os.write(queryPacket)
                os.flush()
            }
            if (conn.responseCode == 200) {
                conn.inputStream.use { it.readBytes() }.takeIf { it.size >= 12 }
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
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
            synchronized(dotLock) {
                try {
                    val sock = ensureDotSocketLocked(key, hostOrIp, sniHost, effectivePort)
                    val out = DataOutputStream(sock.outputStream)
                    val input = DataInputStream(sock.inputStream)
                    out.writeShort(queryPacket.size)
                    out.write(queryPacket)
                    out.flush()

                    val respLen = input.readUnsignedShort()
                    if (respLen in 12..65535) {
                        val buf = ByteArray(respLen)
                        input.readFully(buf)
                        return buf
                    } else {
                        closeDotLocked()
                    }
                } catch (_: Exception) {
                    closeDotLocked()
                }
            }
        }
        return null
    }

    private fun ensureDotSocketLocked(
        key: String,
        hostOrIp: String,
        sniHost: String,
        port: Int
    ): SSLSocket {
        val existing = dotSocket
        if (existing != null && !existing.isClosed && existing.isConnected && dotEndpointKey == key) {
            return existing
        }
        closeDotLocked()
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = factory.createSocket() as SSLSocket
        val params = ssl.sslParameters
        if (sniHost.isNotBlank() && !isIpAddress(sniHost)) {
            params.serverNames = listOf(SNIHostName(sniHost))
            params.endpointIdentificationAlgorithm = "HTTPS"
        }
        ssl.sslParameters = params
        ssl.connect(InetSocketAddress(hostOrIp, port), 3500)
        ssl.soTimeout = 3500
        ssl.startHandshake()
        dotSocket = ssl
        dotEndpointKey = key
        return ssl
    }

    private fun closeDotLocked() {
        try {
            dotSocket?.close()
        } catch (_: Exception) {
        }
        dotSocket = null
        dotEndpointKey = ""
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

    private fun isIpAddress(s: String): Boolean {
        return s.contains(':') || s.all { it.isDigit() || it == '.' }
    }
}
