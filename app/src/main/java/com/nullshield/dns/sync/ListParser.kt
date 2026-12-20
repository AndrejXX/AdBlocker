package com.nullshield.dns.sync

import com.nullshield.dns.engine.CompactHashSet64
import com.nullshield.dns.engine.MutableLongHashSet
import com.nullshield.dns.engine.PrimitiveLongList
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.util.Locale

data class ParseFileStats(
    val validDomains: Int,
    val isHtmlOrInvalid: Boolean
)

data class SourceOverlapStats(
    val totalParsed: Int,
    val uniqueAdded: Int,
    val duplicateCount: Int
)

/**
 * Universal streaming blocklist parser supporting hosts, Adblock DNS (||, @@||),
 * wildcards, and plain domain lists with HTML/captive portal rejection.
 */
object ListParser {

    private val IGNORED_HOSTS = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "0.0.0.0"
    )

    fun validateDownloadedFile(file: File): ParseFileStats {
        if (!file.exists() || file.length() < 4L) {
            return ParseFileStats(0, true)
        }
        var checkedLines = 0
        var validCount = 0
        try {
            BufferedReader(InputStreamReader(FileInputStream(file), Charsets.UTF_8), 32768).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        if (checkedLines < 25) {
                            val lower = trimmed.lowercase(Locale.ROOT)
                            if (lower.startsWith("<!doctype html") ||
                                lower.startsWith("<html") ||
                                lower.startsWith("<head") ||
                                lower.startsWith("<body") ||
                                lower.startsWith("<script") ||
                                lower.contains("<title>")
                            ) {
                                return ParseFileStats(0, true)
                            }
                            checkedLines++
                        }
                        if (parseLine(trimmed) != null) {
                            validCount++
                        }
                    }
                    line = reader.readLine()
                }
            }
        } catch (_: Exception) {
            return ParseFileStats(0, true)
        }
        return ParseFileStats(validCount, validCount == 0)
    }

    fun parseIntoBuffersWithOverlap(
        file: File,
        exactOut: PrimitiveLongList,
        wildcardOut: PrimitiveLongList,
        exceptionOut: PrimitiveLongList,
        seenBlocks: MutableLongHashSet
    ): SourceOverlapStats {
        if (!file.exists()) return SourceOverlapStats(0, 0, 0)
        var total = 0
        var unique = 0
        var dups = 0
        BufferedReader(InputStreamReader(FileInputStream(file), Charsets.UTF_8), 65536).use { reader ->
            var line = reader.readLine()
            while (line != null) {
                val parsed = parseLine(line)
                if (parsed != null) {
                    val hash = CompactHashSet64.hashDomain(parsed.domain)
                    when (parsed.kind) {
                        RuleKind.EXACT_BLOCK -> {
                            total++
                            if (seenBlocks.add(hash)) {
                                exactOut.add(hash)
                                unique++
                            } else {
                                dups++
                            }
                        }
                        RuleKind.WILDCARD_BLOCK -> {
                            total++
                            if (seenBlocks.add(hash)) {
                                wildcardOut.add(hash)
                                unique++
                            } else {
                                dups++
                            }
                        }
                        RuleKind.WILDCARD_EXCEPTION -> {
                            exceptionOut.add(hash)
                        }
                    }
                }
                line = reader.readLine()
            }
        }
        return SourceOverlapStats(total, unique, dups)
    }

    private enum class RuleKind {
        EXACT_BLOCK,
        WILDCARD_BLOCK,
        WILDCARD_EXCEPTION
    }

    private data class ParsedRule(
        val domain: String,
        val kind: RuleKind
    )

    private fun parseLine(rawLine: String): ParsedRule? {
        var line = rawLine.trim()
        if (line.isEmpty()) return null

        val first = line[0]
        if (first == '#' || first == '!' || first == '[' || first == '/') return null

        val hashIdx = line.indexOf('#')
        if (hashIdx > 0) {
            line = line.substring(0, hashIdx).trim()
            if (line.isEmpty()) return null
        }

        if (line.contains("##") || line.contains("#@#") || line.contains("#?#")) return null

        if (line.startsWith("@@||")) {
            val dom = extractAdblockDomain(line.substring(4)) ?: return null
            return ParsedRule(dom, RuleKind.WILDCARD_EXCEPTION)
        }

        if (line.startsWith("||")) {
            val dom = extractAdblockDomain(line.substring(2)) ?: return null
            return ParsedRule(dom, RuleKind.WILDCARD_BLOCK)
        }

        if (line.startsWith("*.")) {
            val dom = cleanValidDomain(line.substring(2)) ?: return null
            return ParsedRule(dom, RuleKind.WILDCARD_BLOCK)
        }

        if (line.startsWith("0.0.0.0") || line.startsWith("127.0.0.1") || line.startsWith("::") || line.startsWith("0 ")) {
            val sepIdx = indexOfWhitespace(line)
            if (sepIdx > 0) {
                var rest = line.substring(sepIdx).trim()
                val nextWs = indexOfWhitespace(rest)
                if (nextWs > 0) rest = rest.substring(0, nextWs)
                val dom = cleanValidDomain(rest) ?: return null
                if (dom in IGNORED_HOSTS) return null
                return ParsedRule(dom, RuleKind.EXACT_BLOCK)
            }
            return null
        }

        if (indexOfWhitespace(line) < 0 && !line.contains('/')) {
            val dom = cleanValidDomain(line) ?: return null
            if (dom in IGNORED_HOSTS) return null
            return ParsedRule(dom, RuleKind.WILDCARD_BLOCK)
        }

        return null
    }

    private fun extractAdblockDomain(body: String): String? {
        val caretIdx = body.indexOf('^')
        val candidate = if (caretIdx >= 0) {
            val afterCaret = body.substring(caretIdx + 1)
            if (afterCaret.isNotEmpty() && !afterCaret.startsWith("$")) return null
            if (afterCaret.contains("badfilter")) return null
            body.substring(0, caretIdx)
        } else {
            val dollarIdx = body.indexOf('$')
            if (dollarIdx >= 0) body.substring(0, dollarIdx) else body
        }
        if (candidate.contains('/') || candidate.contains('*') || candidate.contains(':')) return null
        return cleanValidDomain(candidate)
    }

    private fun cleanValidDomain(raw: String): String? {
        val s = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        val len = s.length
        if (len < 3 || len > 253) return null
        var hasDot = false
        var prevDot = false
        for (i in 0 until len) {
            val c = s[i]
            if (c == '.') {
                if (i == 0 || prevDot) return null
                hasDot = true
                prevDot = true
            } else {
                prevDot = false
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
                if (!ok) return null
            }
        }
        return if (hasDot) s else null
    }

    private fun indexOfWhitespace(s: String): Int {
        for (i in s.indices) {
            val c = s[i]
            if (c == ' ' || c == '\t') return i
        }
        return -1
    }
}
