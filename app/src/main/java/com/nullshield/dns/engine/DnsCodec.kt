package com.nullshield.dns.engine

import com.nullshield.dns.data.BlockMode
import java.io.ByteArrayOutputStream
import java.util.Locale

data class DnsQuery(
    val txId: Int,
    val flags: Int,
    val domain: String,
    val qtype: Int,
    val qclass: Int,
    val questionEndOffset: Int
) {
    val qtypeName: String
        get() = when (qtype) {
            1 -> "A"
            28 -> "AAAA"
            65 -> "HTTPS"
            64 -> "SVCB"
            5 -> "CNAME"
            16 -> "TXT"
            15 -> "MX"
            12 -> "PTR"
            33 -> "SRV"
            255 -> "ANY"
            else -> "T$qtype"
        }
}

object DnsCodec {

    private const val BLOCK_TTL = 60

    fun parseQuery(packet: ByteArray): DnsQuery? {
        if (packet.size < 12) return null
        val txId = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        // Must be a query (QR bit == 0)
        if ((flags and 0x8000) != 0) return null
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val sb = StringBuilder(64)
        var offset = 12
        var jumped = false
        var endAfterName = -1
        var jumps = 0

        while (offset < packet.size) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endAfterName = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= packet.size) return null
                if (!jumped) endAfterName = offset + 2
                val ptr = ((len and 0x3F) shl 8) or (packet[offset + 1].toInt() and 0xFF)
                if (ptr >= packet.size || ++jumps > 8) return null
                offset = ptr
                jumped = true
            } else {
                offset++
                if (offset + len > packet.size) return null
                if (sb.isNotEmpty()) sb.append('.')
                for (i in 0 until len) {
                    sb.append((packet[offset + i].toInt() and 0xFF).toChar())
                }
                offset += len
            }
        }

        if (endAfterName < 0 || endAfterName + 4 > packet.size) return null
        val qtype = ((packet[endAfterName].toInt() and 0xFF) shl 8) or (packet[endAfterName + 1].toInt() and 0xFF)
        val qclass = ((packet[endAfterName + 2].toInt() and 0xFF) shl 8) or (packet[endAfterName + 3].toInt() and 0xFF)
        val domain = sb.toString().lowercase(Locale.ROOT)
        if (domain.isEmpty()) return null

        return DnsQuery(
            txId = txId,
            flags = flags,
            domain = domain,
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = endAfterName + 4
        )
    }

    /**
     * Synthesizes an immediate, standards-compliant blocked DNS response
     * without causing client timeouts or retry storms.
     */
    fun buildBlockedResponse(query: DnsQuery, rawQuery: ByteArray, mode: BlockMode): ByteArray {
        val out = ByteArrayOutputStream(128)
        val rdBit = query.flags and 0x0100

        if (mode == BlockMode.NXDOMAIN) {
            // QR=1, RD=copied, RA=1, RCODE=3 (NXDOMAIN), QD=1, AN=0, NS=1 (SOA), AR=0
            writeShort(out, query.txId)
            writeShort(out, 0x8083 or rdBit)
            writeShort(out, 1) // QDCOUNT
            writeShort(out, 0) // ANCOUNT
            writeShort(out, 1) // NSCOUNT (synthetic SOA for negative caching)
            writeShort(out, 0) // ARCOUNT
            out.write(rawQuery, 12, query.questionEndOffset - 12)
            writeSyntheticSoa(out)
            return out.toByteArray()
        }

        // BlockMode.ZERO_IP
        when (query.qtype) {
            1 -> { // A -> 0.0.0.0
                writeShort(out, query.txId)
                writeShort(out, 0x8080 or rdBit)
                writeShort(out, 1) // QDCOUNT
                writeShort(out, 1) // ANCOUNT
                writeShort(out, 0) // NSCOUNT
                writeShort(out, 0) // ARCOUNT
                out.write(rawQuery, 12, query.questionEndOffset - 12)
                writeShort(out, 0xC00C) // pointer to question name
                writeShort(out, 1)      // TYPE A
                writeShort(out, 1)      // CLASS IN
                writeInt(out, BLOCK_TTL)
                writeShort(out, 4)      // RDLENGTH 4
                out.write(ByteArray(4)) // 0.0.0.0
            }
            28 -> { // AAAA -> ::
                writeShort(out, query.txId)
                writeShort(out, 0x8080 or rdBit)
                writeShort(out, 1)
                writeShort(out, 1)
                writeShort(out, 0)
                writeShort(out, 0)
                out.write(rawQuery, 12, query.questionEndOffset - 12)
                writeShort(out, 0xC00C)
                writeShort(out, 28)     // TYPE AAAA
                writeShort(out, 1)      // CLASS IN
                writeInt(out, BLOCK_TTL)
                writeShort(out, 16)     // RDLENGTH 16
                out.write(ByteArray(16)) // ::
            }
            else -> { // HTTPS, SVCB, CNAME, TXT, etc. -> NOERROR NODATA + SOA (prevents retry storms)
                writeShort(out, query.txId)
                writeShort(out, 0x8080 or rdBit)
                writeShort(out, 1)
                writeShort(out, 0)
                writeShort(out, 1)
                writeShort(out, 0)
                out.write(rawQuery, 12, query.questionEndOffset - 12)
                writeSyntheticSoa(out)
            }
        }
        return out.toByteArray()
    }

    fun buildServFail(rawQuery: ByteArray): ByteArray {
        val len = rawQuery.size.coerceAtLeast(12)
        val resp = rawQuery.copyOf(len)
        val rd = resp[2].toInt() and 0x01
        resp[2] = (0x80 or rd).toByte()
        resp[3] = 0x82.toByte() // RA=1, RCODE=2 (SERVFAIL)
        resp[6] = 0; resp[7] = 0
        resp[8] = 0; resp[9] = 0
        resp[10] = 0; resp[11] = 0
        return resp
    }

    fun rewriteTransactionId(cached: ByteArray, txId: Int): ByteArray {
        val copy = cached.copyOf()
        if (copy.size >= 2) {
            copy[0] = ((txId ushr 8) and 0xFF).toByte()
            copy[1] = (txId and 0xFF).toByte()
        }
        return copy
    }

    fun extractMinTtl(response: ByteArray): Int {
        if (response.size < 12) return 60
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (anCount == 0) return 60

        var offset = 12
        // Skip questions
        for (i in 0 until qdCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 4 > response.size) return 60
            offset += 4
        }

        var minTtl = Int.MAX_VALUE
        for (i in 0 until anCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 10 > response.size) break
            val ttl = ((response[offset + 4].toInt() and 0xFF) shl 24) or
                ((response[offset + 5].toInt() and 0xFF) shl 16) or
                ((response[offset + 6].toInt() and 0xFF) shl 8) or
                (response[offset + 7].toInt() and 0xFF)
            val rdLen = ((response[offset + 8].toInt() and 0xFF) shl 8) or (response[offset + 9].toInt() and 0xFF)
            if (ttl in 1 until minTtl) minTtl = ttl
            offset += 10 + rdLen
            if (offset > response.size) break
        }
        return if (minTtl == Int.MAX_VALUE) 60 else minTtl
    }

    private fun skipName(packet: ByteArray, start: Int): Int {
        var offset = start
        while (offset < packet.size) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) return offset + 1
            if ((len and 0xC0) == 0xC0) return offset + 2
            offset += 1 + len
        }
        return -1
    }

    private fun writeSyntheticSoa(out: ByteArrayOutputStream) {
        // Owner: root (0x00), Type: SOA (6), Class: IN (1), TTL: 60
        out.write(0x00)
        writeShort(out, 6)
        writeShort(out, 1)
        writeInt(out, BLOCK_TTL)
        // RDATA: MNAME (nullshield.local), RNAME (hostmaster.nullshield.local), 5x 32-bit ints
        val rdata = ByteArrayOutputStream(64)
        writeLabel(rdata, "nullshield")
        writeLabel(rdata, "local")
        rdata.write(0x00)
        writeLabel(rdata, "hostmaster")
        writeLabel(rdata, "nullshield")
        writeLabel(rdata, "local")
        rdata.write(0x00)
        writeInt(rdata, 1)          // serial
        writeInt(rdata, 3600)       // refresh
        writeInt(rdata, 600)        // retry
        writeInt(rdata, 86400)      // expire
        writeInt(rdata, BLOCK_TTL)  // minimum
        val rbytes = rdata.toByteArray()
        writeShort(out, rbytes.size)
        out.write(rbytes)
    }

    private fun writeLabel(out: ByteArrayOutputStream, label: String) {
        val bytes = label.toByteArray(Charsets.US_ASCII)
        out.write(bytes.size)
        out.write(bytes)
    }

    private fun writeShort(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun writeInt(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 24) and 0xFF)
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}
