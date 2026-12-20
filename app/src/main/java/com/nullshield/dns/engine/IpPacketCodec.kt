package com.nullshield.dns.engine

import java.util.concurrent.atomic.AtomicInteger

data class ParsedUdpDnsPacket(
    val isIpv6: Boolean,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray
)

/**
 * Pure Kotlin IPv4 / IPv6 + UDP packet parser and response builder with RFC-compliant checksums.
 */
object IpPacketCodec {

    private const val PROTO_UDP = 17
    private val ipv4IdCounter = AtomicInteger(1)

    fun parseUdpDnsPacket(packet: ByteArray, length: Int): ParsedUdpDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4Udp(packet, length)
            6 -> parseIpv6Udp(packet, length)
            else -> null
        }
    }

    private fun parseIpv4Udp(packet: ByteArray, length: Int): ParsedUdpDnsPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = readU16(packet, ihl)
        val dstPort = readU16(packet, ihl + 2)
        if (dstPort != 53) return null

        val udpLen = readU16(packet, ihl + 4)
        val payloadLen = udpLen - 8
        if (payloadLen < 12 || ihl + 8 + payloadLen > length) return null

        val payload = packet.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        return ParsedUdpDnsPacket(false, srcIp, dstIp, srcPort, dstPort, payload)
    }

    private fun parseIpv6Udp(packet: ByteArray, length: Int): ParsedUdpDnsPacket? {
        if (length < 48) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        val udpOffset = 40
        val srcPort = readU16(packet, udpOffset)
        val dstPort = readU16(packet, udpOffset + 2)
        if (dstPort != 53) return null

        val udpLen = readU16(packet, udpOffset + 4)
        val payloadLen = udpLen - 8
        if (payloadLen < 12 || udpOffset + 8 + payloadLen > length) return null

        val payload = packet.copyOfRange(udpOffset + 8, udpOffset + 8 + payloadLen)
        return ParsedUdpDnsPacket(true, srcIp, dstIp, srcPort, dstPort, payload)
    }

    fun buildUdpResponse(request: ParsedUdpDnsPacket, dnsResponse: ByteArray): ByteArray {
        return if (request.isIpv6) {
            buildIpv6UdpResponse(request, dnsResponse)
        } else {
            buildIpv4UdpResponse(request, dnsResponse)
        }
    }

    private fun buildIpv4UdpResponse(req: ParsedUdpDnsPacket, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val out = ByteArray(totalLen)

        // IPv4 Header (20 bytes)
        out[0] = 0x45.toByte() // Version 4, IHL 5
        out[1] = 0x00
        writeU16(out, 2, totalLen)
        writeU16(out, 4, ipv4IdCounter.getAndIncrement() and 0xFFFF)
        writeU16(out, 6, 0x4000) // Don't Fragment
        out[8] = 64.toByte()     // TTL
        out[9] = PROTO_UDP.toByte()
        // Checksum at 10..11 left 0 before calculation
        System.arraycopy(req.dstIp, 0, out, 12, 4) // Swapped Src
        System.arraycopy(req.srcIp, 0, out, 16, 4) // Swapped Dst

        val ipChecksum = computeChecksum(out, 0, 20, 0L)
        writeU16(out, 10, ipChecksum)

        // UDP Header (8 bytes)
        writeU16(out, 20, req.dstPort) // Swapped Src Port (53)
        writeU16(out, 22, req.srcPort) // Swapped Dst Port
        writeU16(out, 24, udpLen)
        writeU16(out, 26, 0)
        System.arraycopy(payload, 0, out, 28, payload.size)

        // IPv4 Pseudo-header sum for UDP checksum
        var pseudo = 0L
        pseudo += readU16(out, 12) + readU16(out, 14)
        pseudo += readU16(out, 16) + readU16(out, 18)
        pseudo += PROTO_UDP
        pseudo += udpLen
        var udpChecksum = computeChecksum(out, 20, udpLen, pseudo)
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        writeU16(out, 26, udpChecksum)

        return out
    }

    private fun buildIpv6UdpResponse(req: ParsedUdpDnsPacket, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 40 + udpLen
        val out = ByteArray(totalLen)

        // IPv6 Header (40 bytes)
        out[0] = 0x60.toByte()
        out[1] = 0
        out[2] = 0
        out[3] = 0
        writeU16(out, 4, udpLen)
        out[6] = PROTO_UDP.toByte()
        out[7] = 64.toByte()
        System.arraycopy(req.dstIp, 0, out, 8, 16)  // Swapped Src
        System.arraycopy(req.srcIp, 0, out, 24, 16) // Swapped Dst

        // UDP Header
        writeU16(out, 40, req.dstPort)
        writeU16(out, 42, req.srcPort)
        writeU16(out, 44, udpLen)
        writeU16(out, 46, 0)
        System.arraycopy(payload, 0, out, 48, payload.size)

        // IPv6 Pseudo-header sum (mandatory for IPv6 UDP)
        var pseudo = 0L
        for (i in 8 until 40 step 2) {
            pseudo += readU16(out, i)
        }
        pseudo += (udpLen ushr 16) and 0xFFFF
        pseudo += udpLen and 0xFFFF
        pseudo += PROTO_UDP

        var udpChecksum = computeChecksum(out, 40, udpLen, pseudo)
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        writeU16(out, 46, udpChecksum)

        return out
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, length: Int, initialSum: Long): Int {
        var sum = initialSum
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readU16(b: ByteArray, off: Int): Int {
        return ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    }

    private fun writeU16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }
}
