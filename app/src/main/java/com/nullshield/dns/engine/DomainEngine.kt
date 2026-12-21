package com.nullshield.dns.engine

import android.content.Context
import com.nullshield.dns.data.AntiDohDomains
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.DnsRewriteRule
import com.nullshield.dns.data.QuickBlockCatalog
import com.nullshield.dns.data.RuleMatchType
import com.nullshield.dns.data.SafeSearchCatalog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.time.LocalTime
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

private data class CompiledPattern(
    val source: String,
    val isRegex: Boolean,
    val regex: Regex
)

private data class UserRulesSnapshot(
    val whitelistExact: Set<String> = emptySet(),
    val whitelistSubdomain: Set<String> = emptySet(),
    val whitelistPatterns: List<CompiledPattern> = emptyList(),
    val blacklistExact: Set<String> = emptySet(),
    val blacklistSubdomain: Set<String> = emptySet(),
    val blacklistPatterns: List<CompiledPattern> = emptyList(),
    val quickBlockMap: Map<String, String> = emptyMap(),
    val scheduleEnabled: Boolean = false,
    val scheduleStartMinutes: Int = 22 * 60,
    val scheduleEndMinutes: Int = 7 * 60,
    val scheduleMap: Map<String, String> = emptyMap(),
    val rewriteMap: Map<String, DnsRewriteRule> = emptyMap(),
    val antiDohBypassEnabled: Boolean = false,
    val safeSearchEnabled: Boolean = false,
    val youtubeRestrictedEnabled: Boolean = false,
    val blockedTlds: Set<String> = emptySet()
)

class DomainEngine(private val context: Context) {

    private val dbFile = File(context.filesDir, "blocklist.nsdb")
    private val lightDbFile = File(context.filesDir, "light_blocklist.nsdb")
    private val compiledRef = AtomicReference(CompiledDatabase.EMPTY)
    private val lightCompiledRef = AtomicReference(CompiledDatabase.EMPTY)
    private val userRulesRef = AtomicReference(UserRulesSnapshot())
    private val tempAllows = ConcurrentHashMap<String, Long>()

    private val _tempAllowCount = MutableStateFlow(0)
    val tempAllowCount: StateFlow<Int> = _tempAllowCount.asStateFlow()

    val compiledRuleCount: Int
        get() = compiledRef.get().totalBlockedRules

    val lightCompiledRuleCount: Int
        get() = lightCompiledRef.get().totalBlockedRules

    fun hasCompiledDatabaseOnDisk(): Boolean = dbFile.exists() && dbFile.length() > 16L

    fun hasLightDatabaseOnDisk(): Boolean = lightDbFile.exists() && lightDbFile.length() > 16L

    fun addTemporaryAllow(rawDomain: String, durationMinutes: Int) {
        val domain = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isBlank()) return
        val expiresAt = System.currentTimeMillis() + (durationMinutes.coerceIn(1, 1440) * 60_000L)
        tempAllows[domain] = expiresAt
        pruneExpiredTempAllows()
    }

    fun removeTemporaryAllow(rawDomain: String, includeSubdomains: Boolean = false) {
        val target = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (target.isBlank()) return
        val suffix = ".$target"
        tempAllows.remove(target)
        if (includeSubdomains) {
            val iter = tempAllows.entries.iterator()
            while (iter.hasNext()) {
                val key = iter.next().key
                if (key == target || key.endsWith(suffix)) iter.remove()
            }
        }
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
        val wPat = ArrayList<CompiledPattern>()
        for (rule in config.userWhitelist) {
            when (rule.matchType) {
                RuleMatchType.EXACT -> wExact.add(rule.domain)
                RuleMatchType.SUBDOMAIN -> wSub.add(rule.domain)
                RuleMatchType.WILDCARD -> compileWildcard(rule.domain)?.let { wPat.add(it) }
                RuleMatchType.REGEX -> compileRegex(rule.domain)?.let { wPat.add(it) }
            }
        }

        val bExact = HashSet<String>()
        val bSub = HashSet<String>()
        val bPat = ArrayList<CompiledPattern>()
        for (rule in config.userBlacklist) {
            when (rule.matchType) {
                RuleMatchType.EXACT -> bExact.add(rule.domain)
                RuleMatchType.SUBDOMAIN -> bSub.add(rule.domain)
                RuleMatchType.WILDCARD -> compileWildcard(rule.domain)?.let { bPat.add(it) }
                RuleMatchType.REGEX -> compileRegex(rule.domain)?.let { bPat.add(it) }
            }
        }

        val qbMap = HashMap<String, String>()
        for (svcId in config.quickBlockIds) {
            val svc = QuickBlockCatalog.byId(svcId) ?: continue
            for (d in svc.domains) {
                qbMap[d] = svc.name
            }
        }

        val schedMap = HashMap<String, String>()
        if (config.scheduleEnabled) {
            for (svcId in config.scheduleServiceIds) {
                val svc = QuickBlockCatalog.byId(svcId) ?: continue
                for (d in svc.domains) {
                    schedMap[d] = svc.name
                }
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
                whitelistPatterns = wPat,
                blacklistExact = bExact,
                blacklistSubdomain = bSub,
                blacklistPatterns = bPat,
                quickBlockMap = qbMap,
                scheduleEnabled = config.scheduleEnabled,
                scheduleStartMinutes = config.scheduleStartMinutes,
                scheduleEndMinutes = config.scheduleEndMinutes,
                scheduleMap = schedMap,
                rewriteMap = rwMap,
                antiDohBypassEnabled = config.antiDohBypassEnabled,
                safeSearchEnabled = config.safeSearchEnabled,
                youtubeRestrictedEnabled = config.youtubeRestrictedEnabled,
                blockedTlds = config.blockedTlds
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

    fun loadLightDatabaseFromDisk(): Int {
        if (!lightDbFile.exists()) return 0
        return try {
            val db = readDatabaseFile(lightDbFile)
            lightCompiledRef.set(db)
            db.totalBlockedRules
        } catch (_: Exception) {
            0
        }
    }

    fun saveAndSwapLightAtomically(db: CompiledDatabase): Boolean {
        val tmp = File(context.filesDir, "light_blocklist.nsdb.tmp")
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
            if (!tmp.renameTo(lightDbFile)) {
                tmp.copyTo(lightDbFile, overwrite = true)
                tmp.delete()
            }
            lightCompiledRef.set(verified)
            true
        } catch (_: Exception) {
            tmp.delete()
            false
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

    fun lookupSafeSearchRewrite(rawDomain: String): Pair<String, String>? {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return null
        val user = userRulesRef.get()
        if (user.safeSearchEnabled) {
            if (domain in SafeSearchCatalog.GOOGLE_DOMAINS) return Pair("Google SafeSearch", SafeSearchCatalog.GOOGLE_SAFE_IP)
            if (domain in SafeSearchCatalog.BING_DOMAINS) return Pair("Bing SafeSearch", SafeSearchCatalog.BING_SAFE_IP)
            if (domain in SafeSearchCatalog.DDG_DOMAINS) return Pair("DuckDuckGo SafeSearch", SafeSearchCatalog.DDG_SAFE_IP)
        }
        if (user.youtubeRestrictedEnabled && domain in SafeSearchCatalog.YOUTUBE_DOMAINS) {
            return Pair("YouTube Restricted", SafeSearchCatalog.YOUTUBE_RESTRICT_IP)
        }
        return null
    }

    fun isScheduleActiveNow(): Boolean {
        val user = userRulesRef.get()
        if (!user.scheduleEnabled || user.scheduleMap.isEmpty()) return false
        return isWithinSchedule(user.scheduleStartMinutes, user.scheduleEndMinutes)
    }

    fun evaluate(rawDomain: String): EvalDecision {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)

        if (isTemporarilyAllowed(domain)) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.TEMP_ALLOW)
        }

        val user = userRulesRef.get()

        if (domain in user.whitelistExact ||
            matchesSuffixSet(domain, user.whitelistSubdomain) != null ||
            matchesPatterns(domain, user.whitelistPatterns) != null
        ) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.USER_WHITELIST)
        }

        if (domain in user.blacklistExact ||
            matchesSuffixSet(domain, user.blacklistSubdomain) != null ||
            matchesPatterns(domain, user.blacklistPatterns) != null
        ) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.USER_BLACKLIST)
        }

        if (user.antiDohBypassEnabled && matchesSuffixSet(domain, AntiDohDomains.DOMAINS) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.ANTI_DOH_BYPASS)
        }

        if (user.quickBlockMap.isNotEmpty() && matchesSuffixMap(domain, user.quickBlockMap) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.QUICK_BLOCK)
        }

        if (user.scheduleEnabled &&
            user.scheduleMap.isNotEmpty() &&
            isWithinSchedule(user.scheduleStartMinutes, user.scheduleEndMinutes) &&
            matchesSuffixMap(domain, user.scheduleMap) != null
        ) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.SCHEDULE_BLOCK)
        }

        if (user.blockedTlds.isNotEmpty()) {
            val tld = extractTld(domain)
            if (tld != null && tld in user.blockedTlds) {
                return EvalDecision(DnsAction.BLOCKED, DnsReason.TLD_BLOCK)
            }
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

    /**
     * Per-App LIGHT evaluation (HaGeZi Multi Light):
     * Respects Temporary Allow, User Whitelist, and User Blacklist,
     * then checks ONLY the lightweight ad-only index (skipping Anti-DoH, Quick Block, Schedule, and full DB).
     */
    fun evaluateLight(rawDomain: String): EvalDecision {
        val domain = rawDomain.trimEnd('.').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)

        if (isTemporarilyAllowed(domain)) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.TEMP_ALLOW)
        }

        val user = userRulesRef.get()

        if (domain in user.whitelistExact ||
            matchesSuffixSet(domain, user.whitelistSubdomain) != null ||
            matchesPatterns(domain, user.whitelistPatterns) != null
        ) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.USER_WHITELIST)
        }

        if (domain in user.blacklistExact ||
            matchesSuffixSet(domain, user.blacklistSubdomain) != null ||
            matchesPatterns(domain, user.blacklistPatterns) != null
        ) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.USER_BLACKLIST)
        }

        val lightDb = lightCompiledRef.get()
        if (lightDb.totalBlockedRules == 0) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.DEFAULT)
        }

        if (!lightDb.wildcardExceptions.isEmpty() && matchesSuffixCompact(domain, lightDb.wildcardExceptions) != null) {
            return EvalDecision(DnsAction.ALLOWED, DnsReason.LIST_EXCEPTION)
        }

        if (!lightDb.exactBlocked.isEmpty() && lightDb.exactBlocked.containsSubstring(domain, 0, domain.length)) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.LIGHT_BLOCKLIST)
        }

        if (!lightDb.wildcardBlocked.isEmpty() && matchesSuffixCompact(domain, lightDb.wildcardBlocked) != null) {
            return EvalDecision(DnsAction.BLOCKED, DnsReason.LIGHT_BLOCKLIST)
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
        matchesSuffixSet(domain, user.whitelistSubdomain)?.let { wlMatch ->
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, "Wildcard Whitelist: *.$wlMatch", us)
        }
        matchesPatterns(domain, user.whitelistPatterns)?.let { pat ->
            val us = (System.nanoTime() - startNs) / 1000L
            val kind = if (pat.isRegex) "Regex Whitelist: /${pat.source}/" else "Wildcard Whitelist: ${pat.source}"
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, kind, us)
        }

        if (domain in user.blacklistExact) {
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, "Exact Blacklist: $domain", us)
        }
        matchesSuffixSet(domain, user.blacklistSubdomain)?.let { blMatch ->
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, "Wildcard Blacklist: *.$blMatch", us)
        }
        matchesPatterns(domain, user.blacklistPatterns)?.let { pat ->
            val us = (System.nanoTime() - startNs) / 1000L
            val kind = if (pat.isRegex) "Regex Blacklist: /${pat.source}/" else "Wildcard Blacklist: ${pat.source}"
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, kind, us)
        }

        lookupSafeSearchRewrite(domain)?.let { ss ->
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.SAFESEARCH, "${ss.first} -> ${ss.second}", us)
        }

        if (user.antiDohBypassEnabled) {
            matchesSuffixSet(domain, AntiDohDomains.DOMAINS)?.let { dohMatch ->
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.ANTI_DOH_BYPASS, "Anti-DoH Bypass: $dohMatch", us)
            }
        }

        matchesSuffixMap(domain, user.quickBlockMap)?.let { qbMatch ->
            val us = (System.nanoTime() - startNs) / 1000L
            return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.QUICK_BLOCK, "Quick Block: ${qbMatch.second} (*.${qbMatch.first})", us)
        }

        if (user.scheduleEnabled &&
            user.scheduleMap.isNotEmpty() &&
            isWithinSchedule(user.scheduleStartMinutes, user.scheduleEndMinutes)
        ) {
            matchesSuffixMap(domain, user.scheduleMap)?.let { scMatch ->
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.SCHEDULE_BLOCK, "Focus Schedule: ${scMatch.second} (*.${scMatch.first})", us)
            }
        }

        if (user.blockedTlds.isNotEmpty()) {
            val tld = extractTld(domain)
            if (tld != null && tld in user.blockedTlds) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.TLD_BLOCK, "TLD Block: *.$tld", us)
            }
        }

        val db = compiledRef.get()
        if (db.totalBlockedRules > 0) {
            matchesSuffixCompact(domain, db.wildcardExceptions)?.let { exMatch ->
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.ALLOWED, DnsReason.LIST_EXCEPTION, "List Exception: @@||$exMatch^", us)
            }
            if (db.exactBlocked.containsSubstring(domain, 0, domain.length)) {
                val us = (System.nanoTime() - startNs) / 1000L
                return RuleTestResult(domain, DnsAction.BLOCKED, DnsReason.BLOCKLIST, "External Blocklist (exact): $domain", us)
            }
            matchesSuffixCompact(domain, db.wildcardBlocked)?.let { wcMatch ->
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

    private fun isWithinSchedule(startMin: Int, endMin: Int): Boolean {
        val now = LocalTime.now()
        val cur = now.hour * 60 + now.minute
        return if (startMin == endMin) {
            true
        } else if (startMin < endMin) {
            cur in startMin until endMin
        } else {
            cur >= startMin || cur < endMin
        }
    }

    private fun compileWildcard(pattern: String): CompiledPattern? {
        val sb = StringBuilder("^")
        for (c in pattern) {
            when (c) {
                '*' -> sb.append(".*")
                '.' -> sb.append("\\.")
                else -> sb.append(Regex.escape(c.toString()))
            }
        }
        sb.append("$")
        return runCatching {
            CompiledPattern(pattern, false, Regex(sb.toString(), RegexOption.IGNORE_CASE))
        }.getOrNull()
    }

    private fun compileRegex(pattern: String): CompiledPattern? {
        return runCatching {
            CompiledPattern(pattern, true, Regex(pattern, RegexOption.IGNORE_CASE))
        }.getOrNull()
    }

    private fun matchesPatterns(domain: String, patterns: List<CompiledPattern>): CompiledPattern? {
        if (patterns.isEmpty()) return null
        for (p in patterns) {
            if (p.regex.containsMatchIn(domain)) return p
        }
        return null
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

    private fun extractTld(domain: String): String? {
        val lastDot = domain.lastIndexOf('.')
        if (lastDot < 0 || lastDot + 1 >= domain.length) return null
        return domain.substring(lastDot + 1)
    }

    companion object {
        private const val MAGIC = 0x4E534431
        private const val FORMAT_VERSION = 1

        private val TWO_PART_SUFFIXES = setOf(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
            "com.au", "net.au", "org.au", "com.br", "com.mx",
            "co.jp", "ne.jp", "or.jp", "co.kr", "com.cn",
            "com.tw", "com.hk", "co.in", "co.nz", "co.za",
            "com.hr", "from.hr", "iz.hr", "com.tr", "com.ua",
            "com.pl", "com.es", "com.sg", "com.my", "com.ar"
        )

        fun extractRootDomain(rawDomain: String): String {
            val domain = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (domain.isEmpty()) return ""
            val parts = domain.split('.')
            if (parts.size <= 2) return domain
            val lastTwo = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
            return if (lastTwo in TWO_PART_SUFFIXES && parts.size >= 3) {
                "${parts[parts.size - 3]}.$lastTwo"
            } else {
                lastTwo
            }
        }
    }
}
