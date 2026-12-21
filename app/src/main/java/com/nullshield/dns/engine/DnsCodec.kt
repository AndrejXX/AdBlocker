package com.nullshield.dns.engine

import com.nullshield.dns.data.BlockMode
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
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
        if ((flags and 0x8000) != 0) return null
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val nameResult = readDomainName(packet, 12) ?: return null
        val endAfterName = nameResult.second
        if (endAfterName < 0 || endAfterName + 4 > packet.size) return null

        val qtype = ((packet[endAfterName].toInt() and 0xFF) shl 8) or (packet[endAfterName + 1].toInt() and 0xFF)
        val qclass = ((packet[endAfterName + 2].toInt() and 0xFF) shl 8) or (packet[endAfterName + 3].toInt() and 0xFF)
        val domain = nameResult.first.lowercase(Locale.ROOT)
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

    fun buildSimpleQuery(domain: String, qtype: Int = 1, txId: Int = 0x4E53): ByteArray {
        val out = ByteArrayOutputStream(64)
        writeShort(out, txId)
        writeShort(out, 0x0100)
        writeShort(out, 1)
        writeShort(out, 0)
        writeShort(out, 0)
        writeShort(out, 0)
        for (label in domain.trim('.').split('.')) {
            if (label.isNotEmpty()) writeLabel(out, label)
        }
        out.write(0x00)
        writeShort(out, qtype)
        writeShort(out, 1)
        return out.toByteArray()
    }

    fun buildRewriteResponse(query: DnsQuery, rawQuery: ByteArray, targetIp: String): ByteArray {
        val addr = try {
            InetAddress.getByName(targetIp)
        } catch (_: Exception) {
            return buildBlockedResponse(query, rawQuery, BlockMode.ZERO_IP)
        }

        val out = ByteArrayOutputStream(128)
        val rdBit = query.flags and 0x0100

        if (query.qtype == 1 && addr is Inet4Address) {
            val ipBytes = addr.address
            writeShort(out, query.txId)
            writeShort(out, 0x8080 or rdBit)
            writeShort(out, 1)
            writeShort(out, 1)
            writeShort(out, 0)
            writeShort(out, 0)
            out.write(rawQuery, 12, query.questionEndOffset - 12)
            writeShort(out, 0xC00C)
            writeShort(out, 1)
            writeShort(out, 1)
            writeInt(out, BLOCK_TTL)
            writeShort(out, 4)
            out.write(ipBytes)
            return out.toByteArray()
        }

        if (query.qtype == 28 && addr is Inet6Address) {
            val ipBytes = addr.address
            writeShort(out, query.txId)
            writeShort(out, 0x8080 or rdBit)
            writeShort(out, 1)
            writeShort(out, 1)
            writeShort(out, 0)
            writeShort(out, 0)
            out.write(rawQuery, 12, query.questionEndOffset - 12)
            writeShort(out, 0xC00C)
            writeShort(out, 28)
            writeShort(out, 1)
            writeInt(out, BLOCK_TTL)
            writeShort(out, 16)
            out.write(ipBytes)
            return out.toByteArray()
        }

        writeShort(out, query.txId)
        writeShort(out, 0x8080 or rdBit)
        writeShort(out, 1)
        writeShort(out, 0)
        writeShort(out, 1)
        writeShort(out, 0)
        out.write(rawQuery, 12, query.questionEndOffset - 12)
        writeSyntheticSoa(out)
        return out.toByteArray()
    }

    fun containsPrivateOrLoopbackIp(response: ByteArray): Boolean {
        if (response.size < 12) return false
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (anCount <= 0) return false

        var offset = 12
        for (i in 0 until qdCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 4 > response.size) return false
            offset += 4
        }

        for (i in 0 until anCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 10 > response.size) break
            val rrType = ((response[offset].toInt() and 0xFF) shl 8) or (response[offset + 1].toInt() and 0xFF)
            val rdLen = ((response[offset + 8].toInt() and 0xFF) shl 8) or (response[offset + 9].toInt() and 0xFF)
            val rdataStart = offset + 10
            if (rdataStart + rdLen > response.size) break

            if (rrType == 1 && rdLen == 4) {
                val b0 = response[rdataStart].toInt() and 0xFF
                val b1 = response[rdataStart + 1].toInt() and 0xFF
                val isZero = b0 == 0 && b1 == 0 && (response[rdataStart + 2].toInt() and 0xFF) == 0 && (response[rdataStart + 3].toInt() and 0xFF) == 0
                if (!isZero) {
                    if (b0 == 127 || b0 == 10 || (b0 == 192 && b1 == 168) ||
                        (b0 == 172 && b1 in 16..31) || (b0 == 169 && b1 == 254)
                    ) return true
                }
            } else if (rrType == 28 && rdLen == 16) {
                var allZero = true
                for (k in 0 until 16) {
                    if (response[rdataStart + k].toInt() != 0) { allZero = false; break }
                }
                if (!allZero) {
                    val b0 = response[rdataStart].toInt() and 0xFF
                    val b1 = response[rdataStart + 1].toInt() and 0xFF
                    var isLoopback = true
                    for (k in 0 until 15) {
                        if (response[rdataStart + k].toInt() != 0) { isLoopback = false; break }
                    }
                    if (isLoopback && (response[rdataStart + 15].toInt() and 0xFF) == 1) return true
                    if ((b0 and 0xFE) == 0xFC) return true
                    if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
                }
            }
            offset = rdataStart + rdLen
        }
        return false
    }

    fun extractCnameTargets(response: ByteArray): List<String> {
        if (response.size < 12) return emptyList()
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (anCount <= 0) return emptyList()

        var offset = 12
        for (i in 0 until qdCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 4 > response.size) return emptyList()
            offset += 4
        }

        val cnames = ArrayList<String>(2)
        for (i in 0 until anCount) {
            offset = skipName(response, offset)
            if (offset < 0 || offset + 10 > response.size) break
            val rrType = ((response[offset].toInt() and 0xFF) shl 8) or (response[offset + 1].toInt() and 0xFF)
            val rdLen = ((response[offset + 8].toInt() and 0xFF) shl 8) or (response[offset + 9].toInt() and 0xFF)
            val rdataStart = offset + 10
            if (rdataStart + rdLen > response.size) break
            if (rrType == 5 && rdLen > 0) {
                val target = readDomainName(response, rdataStart)?.first?.lowercase(Locale.ROOT)
                if (!target.isNullOrBlank()) {
                    cnames.add(target)
                }
            }
            offset = rdataStart + rdLen
        }
        return cnames
    }

    fun buildBlockedResponse(query: DnsQuery, rawQuery: ByteArray, mode: BlockMode): ByteArray {
        val out = ByteArrayOutputStream(128)
        val rdBit = query.flags and 0x0100

        if (mode == BlockMode.NXDOMAIN) {
            writeShort(out, query.txId)
            writeShort(out, 0x8083 or rdBit)
            writeShort(out, 1)
            writeShort(out, 0)
            writeShort(out, 1)
            writeShort(out, 0)
            out.write(rawQuery, 12, query.questionEndOffset - 12)
            writeSyntheticSoa(out)
            return out.toByteArray()
        }

        when (query.qtype) {
            1 -> {
                writeShort(out, query.txId)
                writeShort(out, 0x8080 or rdBit)
                writeShort(out, 1)
                writeShort(out, 1)
                writeShort(out, 0)
                writeShort(out, 0)
                out.write(rawQuery, 12, query.questionEndOffset - 12)
                writeShort(out, 0xC00C)
                writeShort(out, 1)
                writeShort(out, 1)
                writeInt(out, BLOCK_TTL)
                writeShort(out, 4)
                out.write(ByteArray(4))
            }
            28 -> {
                writeShort(out, query.txId)
                writeShort(out, 0x8080 or rdBit)
                writeShort(out, 1)
                writeShort(out, 1)
                writeShort(out, 0)
                writeShort(out, 0)
                out.write(rawQuery, 12, query.questionEndOffset - 12)
                writeShort(out, 0xC00C)
                writeShort(out, 28)
                writeShort(out, 1)
                writeInt(out, BLOCK_TTL)
                writeShort(out, 16)
                out.write(ByteArray(16))
            }
            else -> {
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
        resp[3] = 0x82.toByte()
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

    private fun readDomainName(packet: ByteArray, startOffset: Int): Pair<String, Int>? {
        val sb = StringBuilder(64)
        var offset = startOffset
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
                if (ptr >= packet.size || ++jumps > 10) return null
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
        if (endAfterName < 0) return null
        return Pair(sb.toString(), endAfterName)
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
        out.write(0x00)
        writeShort(out, 6)
        writeShort(out, 1)
        writeInt(out, BLOCK_TTL)
        val rdata = ByteArrayOutputStream(64)
        writeLabel(rdata, "nullshield")
        writeLabel(rdata, "local")
        rdata.write(0x00)
        writeLabel(rdata, "hostmaster")
        writeLabel(rdata, "nullshield")
        writeLabel(rdata, "local")
        rdata.write(0x00)
        writeInt(rdata, 1)
        writeInt(rdata, 3600)
        writeInt(rdata, 600)
        writeInt(rdata, 86400)
        writeInt(rdata, BLOCK_TTL)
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
