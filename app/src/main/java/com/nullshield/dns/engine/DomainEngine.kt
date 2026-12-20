package com.nullshield.dns.engine

import android.content.Context
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.util.Locale
import java.util.concurrent.atomic.AtomicReference

data class EvalDecision(
    val action: DnsAction,
    val reason: DnsReason
)

data class CompiledDatabase(
    val exactBlocked: CompactHashSet64,
    val wildcardBlocked: CompactHashSet64,
    val wildcardExceptions: CompactHashSet64
) {
    val totalBlockedRules: Int
        get() = exactBlocked.size + wildcardBlocked.size

    companion object {
        val EMPTY = CompiledDatabase(
            exactBlocked = CompactHashSet64.EMPTY,
            wildcardBlocked = CompactHashSet64.EMPTY,
            wildcardExceptions = CompactHashSet64.EMPTY
        )
    }
}

private data class UserRulesSnapshot(
    val whitelistExact: Set<String> = emptySet(),
    val whitelistSubdomain: Set<String> = emptySet(),
    val blacklistExact: Set<String> = emptySet(),
    val blacklistSubdomain: Set<String> = emptySet()
)

class DomainEngine(private val context: Context) {

    private val dbFile = File(context.filesDir, "blocklist.nsdb")
    private val compiledRef = AtomicReference(CompiledDatabase.EMPTY)
    private val userRulesRef = AtomicReference(UserRulesSnapshot())

    val compiledRuleCount: Int
        get() = compiledRef.get().totalBlockedRules

    fun hasCompiledDatabaseOnDisk(): Boolean = dbFile.exists() && dbFile.length() > 16L

    fun updateUserRules(config: AppConfig) {
        val wExact = HashSet<String>()
        val wSub = HashSet<String>()
        for (rule in config.userWhitelist) {
            if (rule.includeSubdomains) wSub.add(rule.domain) else wExact.add(rule.domain)
        }
        val bExact = HashSet<String>()
        val bSub = HashSet<String>()
        for (rule in config.userBlacklist) {
            if (rule.includeSubdomains) bSub.add(rule.domain) else bExact.add(rule.domain)
        }
        userRulesRef.set(UserRulesSnapshot(wExact, wSub, bExact, bSub))
    }

    fun swapCompiledDatabase(db: CompiledDatabase) {
        compiledRef.set(db)
    }

    fun loadDatabaseFromDisk(): Int {
        if (!dbFile.exists()) return 0
        return try {
            val db = readDatabaseFile(dbFile)
            compiledRef.set(db)
            db.totalBlockedRules
        } catch (_: Exception) {
            0
        }
    }

    fun saveAndSwapAtomically(db: CompiledDatabase): Boolean {
        val tmp = File(context.filesDir, "blocklist.nsdb.tmp")
        return try {
            DataOutputStream(BufferedOutputStream(tmp.outputStream(), 65536)).use { out ->
                out.writeInt(MAGIC)
                out.writeInt(FORMAT_VERSION)
                db.exactBlocked.writeTo(out)
                db.wildcardBlocked.writeTo(out)
                db.wildcardExceptions.writeTo(out)
            }
            // Verify readable before swapping
            val verified = readDatabaseFile(tmp)
            if (verified.totalBlockedRules != db.totalBlockedRules) {
                tmp.delete()
                return false
            }
            if (!tmp.renameTo(dbFile)) {
                tmp.copyTo(dbFile, overwrite = true)
                tmp.delete()
            }
            compiledRef.set(verified)
            true
        } catch (_: Exception) {
            tmp.delete()
            false
        }
    }

    /**
     * Strict 3-tier priority evaluation:
     * 1. User Whitelist (exact or domain + subdomains)
     * 2. User Blacklist (exact or domain + subdomains)
     * 3. External compiled database (exceptions -> exact -> wildcard suffixes)
     */
    fun evaluate(rawDomain: String): EvalDecision {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)

        val user = userRulesRef.get()

        // Tier 1: User Whitelist (absolute priority)
        if (domain in user.whitelistExact || matchesSuffixSet(domain, user.whitelistSubdomain)) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.USER_WHITELIST)
        }

        // Tier 2: User Blacklist
        if (domain in user.blacklistExact || matchesSuffixSet(domain, user.blacklistSubdomain)) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.USER_BLACKLIST)
        }

        // Tier 3: Compiled External Blocklist Database
        val db = compiledRef.get()
        if (db.totalBlockedRules == 0) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)
        }

        // Check Adblock @@|| exception rules first
        if (!db.wildcardExceptions.isEmpty() && matchesSuffixCompact(domain, db.wildcardExceptions)) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.LIST_EXCEPTION)
        }

        // Exact match (hosts format)
        if (!db.exactBlocked.isEmpty() && db.exactBlocked.containsSubstring(domain, 0, domain.length)) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.BLOCKLIST)
        }

        // Domain + subdomains match (||domain^ or *.domain)
        if (!db.wildcardBlocked.isEmpty() && matchesSuffixCompact(domain, db.wildcardBlocked)) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.BLOCKLIST)
        }

        return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)
    }

    private fun matchesSuffixSet(domain: String, set: Set<String>): Boolean {
        if (set.isEmpty()) return false
        if (domain in set) return true
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < domain.length) {
            val parent = domain.substring(dot + 1)
            if (parent in set) return true
            dot = domain.indexOf('.', dot + 1)
        }
        return false
    }

    private fun matchesSuffixCompact(domain: String, set: CompactHashSet64): Boolean {
        val len = domain.length
        if (set.containsSubstring(domain, 0, len)) return true
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < len) {
            if (set.containsSubstring(domain, dot + 1, len)) return true
            dot = domain.indexOf('.', dot + 1)
        }
        return false
    }

    private fun readDatabaseFile(file: File): CompiledDatabase {
        DataInputStream(BufferedInputStream(file.inputStream(), 65536)).use { input ->
            val magic = input.readInt()
            val version = input.readInt()
            if (magic != MAGIC || version != FORMAT_VERSION) {
                throw IllegalStateException("Unsupported nsdb format")
            }
            val exact = CompactHashSet64.readFrom(input)
            val wildcard = CompactHashSet64.readFrom(input)
            val exceptions = CompactHashSet64.readFrom(input)
            return CompiledDatabase(exact, wildcard, exceptions)
        }
    }

    companion object {
        private const val MAGIC = 0x4E534431 // "NSD1"
        private const val FORMAT_VERSION = 1
    }
}
