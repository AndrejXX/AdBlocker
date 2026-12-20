package com.nullshield.dns.engine

import android.content.Context
import com.nullshield.dns.data.AntiDohDomains
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.DnsRewriteRule
import com.nullshield.dns.data.QuickBlockCatalog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

data class EvalDecision(
    val action: DnsAction,
    val reason: DnsReason
)

data class RuleTestResult(
    val domain: String,
    val action: DnsAction,
    val reason: DnsReason,
    val matchedDetail: String,
    val elapsedMicros: Long
)

data class TempAllowEntry(
    val domain: String,
    val expiresAtMs: Long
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
    val blacklistSubdomain: Set<String> = emptySet(),
    val quickBlockMap: Map<String, String> = emptyMap(),
    val rewriteMap: Map<String, DnsRewriteRule> = emptyMap(),
    val antiDohBypassEnabled: Boolean = false
)

class DomainEngine(private val context: Context) {

    private val dbFile = File(context.filesDir, "blocklist.nsdb")
    private val compiledRef = AtomicReference(CompiledDatabase.EMPTY)
    private val userRulesRef = AtomicReference(UserRulesSnapshot())
    private val tempAllows = ConcurrentHashMap<String, Long>()

    private val _tempAllowCount = MutableStateFlow(0)
    val tempAllowCount: StateFlow<Int> = _tempAllowCount.asStateFlow()

    val compiledRuleCount: Int
        get() = compiledRef.get().totalBlockedRules

    fun hasCompiledDatabaseOnDisk(): Boolean = dbFile.exists() && dbFile.length() > 16L

    fun addTemporaryAllow(rawDomain: String, durationMinutes: Int) {
        val domain = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isBlank()) return
        val expiresAt = System.currentTimeMillis() + (durationMinutes.coerceIn(1, 240) * 60_000L)
        tempAllows[domain] = expiresAt
        pruneExpiredTempAllows()
    }

    fun clearAllTemporaryAllows() {
        tempAllows.clear()
        _tempAllowCount.value = 0
    }

    fun getActiveTemporaryAllows(): List<TempAllowEntry> {
        pruneExpiredTempAllows()
        return tempAllows.entries
            .map { TempAllowEntry(it.key, it.value) }
            .sortedBy { it.expiresAtMs }
    }

    private fun pruneExpiredTempAllows() {
        val now = System.currentTimeMillis()
        val iter = tempAllows.entries.iterator()
        while (iter.hasNext()) {
            if (iter.next().value <= now) iter.remove()
        }
        _tempAllowCount.value = tempAllows.size
    }

    private fun isTemporarilyAllowed(domain: String): Boolean {
        if (tempAllows.isEmpty()) return false
        val now = System.currentTimeMillis()
        val exactExp = tempAllows[domain]
        if (exactExp != null) {
            if (exactExp > now) return true
            tempAllows.remove(domain)
            _tempAllowCount.value = tempAllows.size
        }
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < domain.length) {
            val parent = domain.substring(dot + 1)
            val exp = tempAllows[parent]
            if (exp != null) {
                if (exp > now) return true
                tempAllows.remove(parent)
                _tempAllowCount.value = tempAllows.size
            }
            dot = domain.indexOf('.', dot + 1)
        }
        return false
    }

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
        val qbMap = HashMap<String, String>()
        for (svcId in config.quickBlockIds) {
            val svc = QuickBlockCatalog.byId(svcId) ?: continue
            for (d in svc.domains) {
                qbMap[d] = svc.name
            }
        }
        val rwMap = HashMap<String, DnsRewriteRule>()
        for (rw in config.dnsRewrites) {
            rwMap[rw.domain] = rw
        }
        userRulesRef.set(
            UserRulesSnapshot(
                whitelistExact = wExact,
                whitelistSubdomain = wSub,
                blacklistExact = bExact,
                blacklistSubdomain = bSub,
                quickBlockMap = qbMap,
                rewriteMap = rwMap,
                antiDohBypassEnabled = config.antiDohBypassEnabled
            )
        )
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

    fun lookupRewrite(rawDomain: String): DnsRewriteRule? {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return null
        return userRulesRef.get().rewriteMap[domain]
    }

    /**
     * Strict priority evaluation:
     * 0. Temporary Allow (5/15/60m)
     * 1. User Whitelist (exact or domain + subdomains)
     * 2. User Blacklist (exact or domain + subdomains)
     * 3. Anti-DoH Bypass (if enabled)
     * 4. Quick Block Services
     * 5. External compiled database (exceptions -> exact -> wildcard suffixes)
     */
    fun evaluate(rawDomain: String): EvalDecision {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)

        if (isTemporarilyAllowed(domain)) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.TEMP_ALLOW)
        }

        val user = userRulesRef.get()

        if (domain in user.whitelistExact || matchesSuffixSet(domain, user.whitelistSubdomain) != null) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.USER_WHITELIST)
        }

        if (domain in user.blacklistExact || matchesSuffixSet(domain, user.blacklistSubdomain) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.USER_BLACKLIST)
        }

        if (user.antiDohBypassEnabled && matchesSuffixSet(domain, AntiDohDomains.DOMAINS) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.ANTI_DOH_BYPASS)
        }

        if (user.quickBlockMap.isNotEmpty() && matchesSuffixMap(domain, user.quickBlockMap) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.QUICK_BLOCK)
        }

        val db = compiledRef.get()
        if (db.totalBlockedRules == 0) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)
        }

        if (!db.wildcardExceptions.isEmpty() && matchesSuffixCompact(domain, db.wildcardExceptions) != null) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.LIST_EXCEPTION)
        }

        if (!db.exactBlocked.isEmpty() && db.exactBlocked.containsSubstring(domain, 0, domain.length)) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.BLOCKLIST)
        }

        if (!db.wildcardBlocked.isEmpty() && matchesSuffixCompact(domain, db.wildcardBlocked) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.BLOCKLIST)
        }

        return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)
    }

    fun explain(rawDomain: String): RuleTestResult {
        val startNs = System.nanoTime()
        val domain = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) {
            return RuleTestResult("", DnsAction.ALLOWED, DnsReason.DEFAULT, "Empty domain", 0L)
        }

        val user = userRulesRef.get()

        val rw = user.rewriteMap[domain]
        if (rw != null) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.DNS_REWRITE, "Local DNS Rewrite -> ${rw.targetIp}", us)
        }

        if (isTemporarilyAllowed(domain)) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, "Temporary Allow active", us)
        }

        if (domain in user.whitelistExact) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, "Exact Whitelist: $domain", us)
        }
        val wlMatch = matchesSuffixSet(domain, user.whitelistSubdomain)
        if (wlMatch != null) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, "Wildcard Whitelist: *.$wlMatch", us)
        }

        if (domain in user.blacklistExact) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, "Exact Blacklist: $domain", us)
        }
        val blMatch = matchesSuffixSet(domain, user.blacklistSubdomain)
        if (blMatch != null) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, "Wildcard Blacklist: *.$blMatch", us)
        }

        if (user.antiDohBypassEnabled) {
            val dohMatch = matchesSuffixSet(domain, AntiDohDomains.DOMAINS)
            if (dohMatch != null) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.ANTI_DOH_BYPASS, "Anti-DoH Bypass: $dohMatch", us)
            }
        }

        val qbMatch = matchesSuffixMap(domain, user.quickBlockMap)
        if (qbMatch != null) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.QUICK_BLOCK, "Quick Block: ${qbMatch.second} (*.${qbMatch.first})", us)
        }

        val db = compiledRef.get()
        if (db.totalBlockedRules > 0) {
            val exMatch = matchesSuffixCompact(domain, db.wildcardExceptions)
            if (exMatch != null) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.LIST_EXCEPTION, "List Exception: @@||$exMatch^", us)
            }
            if (db.exactBlocked.containsSubstring(domain, 0, domain.length)) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.BLOCKLIST, "External Blocklist (exact): $domain", us)
            }
            val wcMatch = matchesSuffixCompact(domain, db.wildcardBlocked)
            if (wcMatch != null) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.BLOCKLIST, "External Blocklist: ||$wcMatch^", us)
            }
        }

        val us = (System.nanoTime() - startNs) / 1000L
        val detail = if (db.totalBlockedRules == 0) {
            "No matching rule (external blocklist not synced yet)"
        } else {
            "No blocking rule matched — forwarded to Upstream DNS"
        }
        return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.DEFAULT, detail, us)
    }

    private fun matchesSuffixSet(domain: String, set: Set<String>): String? {
        if (set.isEmpty()) return null
        if (domain in set) return domain
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < domain.length) {
            val parent = domain.substring(dot + 1)
            if (parent in set) return parent
            dot = domain.indexOf('.', dot + 1)
        }
        return null
    }

    private fun matchesSuffixMap(domain: String, map: Map<String, String>): Pair<String, String>? {
        if (map.isEmpty()) return null
        map[domain]?.let { return Pair(domain, it) }
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < domain.length) {
            val parent = domain.substring(dot + 1)
            map[parent]?.let { return Pair(parent, it) }
            dot = domain.indexOf('.', dot + 1)
        }
        return null
    }

    private fun matchesSuffixCompact(domain: String, set: CompactHashSet64): String? {
        if (set.isEmpty()) return null
        val len = domain.length
        if (set.containsSubstring(domain, 0, len)) return domain
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < len) {
            if (set.containsSubstring(domain, dot + 1, len)) {
                return domain.substring(dot + 1, len)
            }
            dot = domain.indexOf('.', dot + 1)
        }
        return null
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
        private const val MAGIC = 0x4E534431
        private const val FORMAT_VERSION = 1
    }
}
