package com.nullshield.dns.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.util.Locale
import java.util.UUID

class ConfigStore(private val context: Context) {

    private val lock = Any()
    private val configFile = File(context.filesDir, "nullshield_config.json")

    private val _config = MutableStateFlow(loadFromDisk())
    val config: StateFlow<AppConfig> = _config.asStateFlow()

    val current: AppConfig
        get() = _config.value

    fun update(transform: (AppConfig) -> AppConfig): AppConfig {
        synchronized(lock) {
            val updated = transform(_config.value)
            _config.value = updated
            saveToDisk(updated)
            return updated
        }
    }

    fun addWhitelist(rawInput: String, includeSubdomains: Boolean, note: String = "", expiresAtMs: Long = 0L): Boolean {
        val parsed = parseUserRule(rawInput, includeSubdomains) ?: return false
        val rule = parsed.copy(note = note.trim(), expiresAtMs = expiresAtMs)
        update { cfg ->
            val newWhitelist = cfg.userWhitelist.filterNot { it.domain == rule.domain } + rule
            val newBlacklist = cfg.userBlacklist.filterNot { it.domain == rule.domain }
            cfg.copy(
                userWhitelist = newWhitelist.sortedBy { it.domain },
                userBlacklist = newBlacklist
            )
        }
        return true
    }

    fun removeWhitelist(domain: String) {
        update { cfg ->
            cfg.copy(userWhitelist = cfg.userWhitelist.filterNot { it.domain.equals(domain, ignoreCase = true) })
        }
    }

    fun addBlacklist(rawInput: String, includeSubdomains: Boolean, note: String = "", expiresAtMs: Long = 0L): Boolean {
        val parsed = parseUserRule(rawInput, includeSubdomains) ?: return false
        val rule = parsed.copy(note = note.trim(), expiresAtMs = expiresAtMs)
        update { cfg ->
            val newBlacklist = cfg.userBlacklist.filterNot { it.domain == rule.domain } + rule
            val newWhitelist = cfg.userWhitelist.filterNot { it.domain == rule.domain }
            cfg.copy(
                userBlacklist = newBlacklist.sortedBy { it.domain },
                userWhitelist = newWhitelist
            )
        }
        return true
    }

    fun updateRuleNote(domain: String, isWhitelist: Boolean, rawNote: String) {
        val clean = rawNote.trim().take(120)
        update { cfg ->
            if (isWhitelist) {
                cfg.copy(userWhitelist = cfg.userWhitelist.map {
                    if (it.domain.equals(domain, ignoreCase = true)) it.copy(note = clean) else it
                })
            } else {
                cfg.copy(userBlacklist = cfg.userBlacklist.map {
                    if (it.domain.equals(domain, ignoreCase = true)) it.copy(note = clean) else it
                })
            }
        }
    }

    fun setBlockedTld(rawTld: String, enabled: Boolean): Boolean {
        val clean = normalizeTld(rawTld) ?: return false
        update { cfg ->
            val next = if (enabled) cfg.blockedTlds + clean else cfg.blockedTlds - clean
            cfg.copy(blockedTlds = next)
        }
        return true
    }

    fun setBlockedTlds(rawTlds: Set<String>) {
        val cleaned = rawTlds.mapNotNull { normalizeTld(it) }.toSet()
        update { it.copy(blockedTlds = cleaned) }
    }

    fun pruneExpiredRules(): Int {
        val now = System.currentTimeMillis()
        var removed = 0
        update { cfg ->
            val wKeep = cfg.userWhitelist.filterNot { it.isExpired(now) }
            val bKeep = cfg.userBlacklist.filterNot { it.isExpired(now) }
            removed = (cfg.userWhitelist.size - wKeep.size) + (cfg.userBlacklist.size - bKeep.size)
            if (removed == 0) cfg else cfg.copy(userWhitelist = wKeep, userBlacklist = bKeep)
        }
        return removed
    }

    fun bulkDeleteRules(domains: Set<String>, isWhitelist: Boolean) {
        if (domains.isEmpty()) return
        val lower = domains.map { it.lowercase(Locale.ROOT) }.toSet()
        update { cfg ->
            if (isWhitelist) {
                cfg.copy(userWhitelist = cfg.userWhitelist.filterNot { it.domain.lowercase(Locale.ROOT) in lower })
            } else {
                cfg.copy(userBlacklist = cfg.userBlacklist.filterNot { it.domain.lowercase(Locale.ROOT) in lower })
            }
        }
    }

    fun bulkSetAppPolicy(packages: Set<String>, policy: AppDnsPolicy) {
        if (packages.isEmpty()) return
        update { cfg ->
            var ex = cfg.excludedPackages - packages
            var li = cfg.lightPackages - packages
            var bl = cfg.blockedPackages - packages
            when (policy) {
                AppDnsPolicy.BYPASS -> ex = ex + packages
                AppDnsPolicy.LIGHT -> li = li + packages
                AppDnsPolicy.BLOCK_ALL -> bl = bl + packages
                AppDnsPolicy.FILTER -> Unit
            }
            cfg.copy(excludedPackages = ex, lightPackages = li, blockedPackages = bl)
        }
    }

    fun setAppCustomDns(packageName: String, upstreamId: String?) {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return
        update { cfg ->
            val next = cfg.appCustomDnsMap.toMutableMap()
            if (upstreamId.isNullOrBlank()) next.remove(pkg) else next[pkg] = upstreamId
            cfg.copy(appCustomDnsMap = next)
        }
    }

    fun setPrivacyPackEnabled(packId: String, enabled: Boolean) {
        update { cfg ->
            val next = if (enabled) cfg.privacyPackIds + packId else cfg.privacyPackIds - packId
            cfg.copy(privacyPackIds = next)
        }
    }

    fun setNrdBlockingEnabled(enabled: Boolean) {
        update { cfg ->
            val updatedSources = cfg.sources.map { s ->
                if (s.id == DefaultSources.ID_HAGEZI_NRD) s.copy(enabled = enabled) else s
            }
            cfg.copy(blockNrdEnabled = enabled, sources = updatedSources)
        }
    }

    fun toggleWatchlistDomain(rawDomain: String): Boolean {
        val dom = normalizeDomain(rawDomain) ?: return false
        var added = false
        update { cfg ->
            if (dom in cfg.watchlistDomains) {
                added = false
                cfg.copy(watchlistDomains = cfg.watchlistDomains - dom)
            } else {
                added = true
                cfg.copy(watchlistDomains = cfg.watchlistDomains + dom)
            }
        }
        return added
    }

    fun toggleWatchlistApp(packageName: String): Boolean {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return false
        var added = false
        update { cfg ->
            if (pkg in cfg.watchlistApps) {
                added = false
                cfg.copy(watchlistApps = cfg.watchlistApps - pkg)
            } else {
                added = true
                cfg.copy(watchlistApps = cfg.watchlistApps + pkg)
            }
        }
        return added
    }

    fun saveNamedProfile(name: String): SavedConfigProfile? {
        val cleanName = name.trim().take(32)
        if (cleanName.isEmpty()) return null
        val cfg = current
        val existing = cfg.savedProfiles.firstOrNull { it.name.equals(cleanName, ignoreCase = true) }
        val snap = SavedConfigProfile(
            id = existing?.id ?: ("prof_" + UUID.randomUUID().toString().take(8)),
            name = cleanName,
            filterProfile = cfg.profile,
            upstreamId = cfg.upstreamId,
            fallbackUpstreamId = cfg.fallbackUpstreamId,
            blockedTlds = cfg.blockedTlds,
            privacyPackIds = cfg.privacyPackIds,
            blockPunycodeEnabled = cfg.blockPunycodeEnabled,
            dnsRebindingProtection = cfg.dnsRebindingProtection,
            dgaSensitivity = cfg.dgaSensitivity,
            blockAaaaEnabled = cfg.blockAaaaEnabled,
            safeSearchEnabled = cfg.safeSearchEnabled,
            youtubeRestrictedEnabled = cfg.youtubeRestrictedEnabled
        )
        update { cur ->
            val updated = cur.savedProfiles.filterNot { it.id == snap.id } + snap
            cur.copy(savedProfiles = updated, activeNamedProfileId = snap.id)
        }
        return snap
    }

    fun applyNamedProfile(profileIdOrName: String): SavedConfigProfile? {
        val snap = current.savedProfiles.firstOrNull {
            it.id == profileIdOrName || it.name.equals(profileIdOrName, ignoreCase = true)
        } ?: return null
        applyProfile(snap.filterProfile)
        update { cur ->
            cur.copy(
                upstreamId = snap.upstreamId,
                fallbackUpstreamId = snap.fallbackUpstreamId,
                blockedTlds = snap.blockedTlds,
                privacyPackIds = snap.privacyPackIds,
                blockPunycodeEnabled = snap.blockPunycodeEnabled,
                dnsRebindingProtection = snap.dnsRebindingProtection,
                dgaSensitivity = snap.dgaSensitivity,
                blockAaaaEnabled = snap.blockAaaaEnabled,
                safeSearchEnabled = snap.safeSearchEnabled,
                youtubeRestrictedEnabled = snap.youtubeRestrictedEnabled,
                activeNamedProfileId = snap.id
            )
        }
        return snap
    }

    fun deleteNamedProfile(profileId: String) {
        update { cur ->
            cur.copy(
                savedProfiles = cur.savedProfiles.filterNot { it.id == profileId },
                activeNamedProfileId = if (cur.activeNamedProfileId == profileId) "" else cur.activeNamedProfileId
            )
        }
    }

    fun exportCompactShareJson(): String {
        val cfg = current
        val obj = JSONObject()
        obj.put("v", 1)
        obj.put("u", cfg.upstreamId)
        obj.put("p", cfg.profile.name)
        val tArr = JSONArray(); cfg.blockedTlds.sorted().forEach { tArr.put(it) }
        obj.put("t", tArr)
        val wArr = JSONArray(); cfg.userWhitelist.take(40).forEach { wArr.put(if (it.matchType == RuleMatchType.SUBDOMAIN) "*.${it.domain}" else it.domain) }
        obj.put("w", wArr)
        val bArr = JSONArray(); cfg.userBlacklist.take(40).forEach { bArr.put(if (it.matchType == RuleMatchType.SUBDOMAIN) "*.${it.domain}" else it.domain) }
        obj.put("b", bArr)
        val pkArr = JSONArray(); cfg.privacyPackIds.sorted().forEach { pkArr.put(it) }
        obj.put("k", pkArr)
        return obj.toString()
    }

    fun importCompactShareJson(raw: String): Result<String> = runCatching {
        val obj = JSONObject(raw.trim())
        if (obj.has("sources") && obj.has("userWhitelist")) {
            importJson(raw).getOrThrow()
            return@runCatching "Full backup imported"
        }
        var wlAdded = 0
        var blAdded = 0
        obj.optJSONArray("w")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i)
                val sub = s.startsWith("*.")
                if (addWhitelist(s.removePrefix("*."), sub)) wlAdded++
            }
        }
        obj.optJSONArray("b")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i)
                val sub = s.startsWith("*.")
                if (addBlacklist(s.removePrefix("*."), sub)) blAdded++
            }
        }
        val tlds = readStringSet(obj.optJSONArray("t")).mapNotNull { normalizeTld(it) }.toSet()
        val packs = readStringSet(obj.optJSONArray("k"))
        val upId = obj.optString("u", "")
        update { cur ->
            cur.copy(
                upstreamId = if (upId.isNotBlank()) upId else cur.upstreamId,
                blockedTlds = cur.blockedTlds + tlds,
                privacyPackIds = cur.privacyPackIds + packs
            )
        }
        "Imported $wlAdded allow, $blAdded block, ${tlds.size} TLDs"
    }

    fun removeBlacklist(domain: String) {
        update { cfg ->
            cfg.copy(userBlacklist = cfg.userBlacklist.filterNot { it.domain.equals(domain, ignoreCase = true) })
        }
    }

    fun addRewrite(rawDomain: String, rawIp: String): Boolean {
        val normalized = normalizeDomain(rawDomain) ?: return false
        val ip = normalizeIpLiteral(rawIp) ?: return false
        update { cfg ->
            val updated = cfg.dnsRewrites.filterNot { it.domain == normalized } +
                DnsRewriteRule(normalized, ip, System.currentTimeMillis())
            cfg.copy(dnsRewrites = updated.sortedBy { it.domain })
        }
        return true
    }

    fun removeRewrite(domain: String) {
        val normalized = domain.lowercase(Locale.ROOT)
        update { cfg ->
            cfg.copy(dnsRewrites = cfg.dnsRewrites.filterNot { it.domain == normalized })
        }
    }

    fun setQuickBlockEnabled(serviceId: String, enabled: Boolean) {
        update { cfg ->
            val next = cfg.quickBlockIds.toMutableSet()
            if (enabled) next.add(serviceId) else next.remove(serviceId)
            cfg.copy(quickBlockIds = next)
        }
    }

    fun addTrustedWifi(rawSsid: String): Boolean {
        val clean = rawSsid.trim().trim('"')
        if (clean.isBlank() || clean.equals("<unknown ssid>", ignoreCase = true)) return false
        update { cfg ->
            cfg.copy(trustedWifiSsids = cfg.trustedWifiSsids + clean)
        }
        return true
    }

    fun removeTrustedWifi(ssid: String) {
        update { cfg ->
            cfg.copy(trustedWifiSsids = cfg.trustedWifiSsids.filterNot { it.equals(ssid, ignoreCase = true) }.toSet())
        }
    }

    fun setAppPolicy(packageName: String, policy: AppDnsPolicy) {
        update { cfg ->
            val nextExcluded = cfg.excludedPackages.toMutableSet()
            val nextLight = cfg.lightPackages.toMutableSet()
            val nextBlocked = cfg.blockedPackages.toMutableSet()
            nextExcluded.remove(packageName)
            nextLight.remove(packageName)
            nextBlocked.remove(packageName)
            when (policy) {
                AppDnsPolicy.FILTER -> Unit
                AppDnsPolicy.LIGHT -> nextLight.add(packageName)
                AppDnsPolicy.BYPASS -> nextExcluded.add(packageName)
                AppDnsPolicy.BLOCK_ALL -> nextBlocked.add(packageName)
            }
            cfg.copy(
                excludedPackages = nextExcluded,
                lightPackages = nextLight,
                blockedPackages = nextBlocked
            )
        }
    }

    fun getAppPolicy(packageName: String): AppDnsPolicy {
        val cfg = current
        return when {
            packageName in cfg.excludedPackages -> AppDnsPolicy.BYPASS
            packageName in cfg.blockedPackages -> AppDnsPolicy.BLOCK_ALL
            packageName in cfg.lightPackages -> AppDnsPolicy.LIGHT
            else -> AppDnsPolicy.FILTER
        }
    }

    fun addOrUpdateCustomDnsProfile(
        existingId: String?,
        name: String,
        protocol: DnsProtocol,
        endpoint: String,
        tlsHost: String,
        port: Int,
        selectAsPrimary: Boolean = true
    ): CustomDnsProfile {
        val id = existingId?.takeIf { it.isNotBlank() } ?: ("custom_" + UUID.randomUUID().toString().take(8))
        val cleanName = name.trim().ifBlank { "Custom ${protocol.name}" }
        val profile = CustomDnsProfile(
            id = id,
            name = cleanName,
            protocol = protocol,
            endpoint = endpoint.trim(),
            tlsHost = tlsHost.trim(),
            port = port
        )
        update { cfg ->
            val updated = cfg.customDnsProfiles.filterNot { it.id == id } + profile
            cfg.copy(
                customDnsProfiles = updated.sortedBy { it.name.lowercase(Locale.ROOT) },
                upstreamId = if (selectAsPrimary) id else cfg.upstreamId
            )
        }
        return profile
    }

    fun removeCustomDnsProfile(profileId: String) {
        update { cfg ->
            val updated = cfg.customDnsProfiles.filterNot { it.id == profileId }
            val nextPrimary = if (cfg.upstreamId == profileId) "cloudflare_doh" else cfg.upstreamId
            val nextFallback = if (cfg.fallbackUpstreamId == profileId) UpstreamPresets.NONE_ID else cfg.fallbackUpstreamId
            cfg.copy(
                customDnsProfiles = updated,
                upstreamId = nextPrimary,
                fallbackUpstreamId = nextFallback
            )
        }
    }

    fun applyProfile(profile: FilterProfile) {
        update { cfg ->
            if (profile == FilterProfile.CUSTOM) {
                cfg.copy(profile = FilterProfile.CUSTOM)
            } else {
                val targetIds = when (profile) {
                    FilterProfile.LIGHT -> DefaultSources.LIGHT_IDS
                    FilterProfile.BALANCED -> DefaultSources.BALANCED_IDS
                    FilterProfile.STRICT -> DefaultSources.STRICT_IDS
                    FilterProfile.CUSTOM -> emptySet()
                }
                val updatedSources = cfg.sources.map { src ->
                    if (src.isBuiltIn) {
                        src.copy(enabled = src.id in targetIds)
                    } else {
                        src
                    }
                }
                cfg.copy(profile = profile, sources = updatedSources)
            }
        }
    }

    fun setSourceEnabled(sourceId: String, enabled: Boolean) {
        update { cfg ->
            val updated = cfg.sources.map { if (it.id == sourceId) it.copy(enabled = enabled) else it }
            cfg.copy(profile = detectProfile(updated), sources = updated)
        }
    }

    fun addCustomSource(name: String, url: String): Boolean {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("https://") && !cleanUrl.startsWith("http://")) return false
        val cleanName = name.trim().ifBlank { cleanUrl.removePrefix("https://").removePrefix("http://").substringBefore("/") }
        val newSource = BlocklistSource(
            id = "custom_" + UUID.randomUUID().toString().take(8),
            name = cleanName,
            url = cleanUrl,
            enabled = true,
            isBuiltIn = false,
            category = SourceCategory.CUSTOM,
            description = cleanUrl
        )
        update { cfg ->
            val updated = cfg.sources + newSource
            cfg.copy(profile = FilterProfile.CUSTOM, sources = updated)
        }
        return true
    }

    fun addLocalSource(name: String, localId: String, domainCount: Int): BlocklistSource {
        val cleanName = name.trim().ifBlank { "Local Blocklist" }
        val newSource = BlocklistSource(
            id = localId,
            name = cleanName,
            url = "local://$localId",
            enabled = true,
            isBuiltIn = false,
            category = SourceCategory.CUSTOM,
            description = "Offline local file ($domainCount rules)",
            lastSyncMs = System.currentTimeMillis(),
            domainCount = domainCount
        )
        update { cfg ->
            val updated = cfg.sources.filterNot { it.id == localId } + newSource
            cfg.copy(profile = FilterProfile.CUSTOM, sources = updated)
        }
        return newSource
    }

    fun setScheduleAppPackages(pkgs: Set<String>) {
        update { it.copy(scheduleAppPackages = pkgs) }
    }

    fun clearWhitelist() {
        update { cur -> cur.copy(userWhitelist = emptyList()) }
    }

    fun clearBlacklist() {
        update { cur -> cur.copy(userBlacklist = emptyList()) }
    }

    fun clearRewrites() {
        update { cur -> cur.copy(dnsRewrites = emptyList()) }
    }

    fun resetAllAppPolicies() {
        update { cur ->
            cur.copy(
                excludedPackages = emptySet(),
                blockedPackages = emptySet(),
                lightPackages = emptySet(),
                appCustomDnsMap = emptyMap()
            )
        }
    }

    fun clearQuickBlocks() {
        update { cur -> cur.copy(quickBlockIds = emptySet()) }
    }

    fun clearPrivacyPacks() {
        update { cur -> cur.copy(privacyPackIds = emptySet()) }
    }

    fun removeAllCustomSources(): Int {
        var removed = 0
        update { cur ->
            val kept = cur.sources.filter { it.isBuiltIn && it.category != SourceCategory.CUSTOM }
            removed = (cur.sources.size - kept.size).coerceAtLeast(0)
            cur.copy(sources = kept, profile = detectProfile(kept))
        }
        return removed
    }

    fun clearWatchlist() {
        update { cur -> cur.copy(watchlistDomains = emptySet(), watchlistApps = emptySet()) }
    }

    fun clearTrustedWifis() {
        update { cur -> cur.copy(trustedWifiSsids = emptySet()) }
    }

    fun clearCustomDnsProfiles() {
        update { cur ->
            val resetPrimary = cur.customDnsProfiles.any { it.id == cur.upstreamId }
            val resetFallback = cur.customDnsProfiles.any { it.id == cur.fallbackUpstreamId }
            cur.copy(
                customDnsProfiles = emptyList(),
                upstreamId = if (resetPrimary) "cloudflare_doh" else cur.upstreamId,
                fallbackUpstreamId = if (resetFallback) UpstreamPresets.NONE_ID else cur.fallbackUpstreamId
            )
        }
    }

    fun removeCustomSource(sourceId: String) {
        update { cfg ->
            val updated = cfg.sources.filterNot { it.id == sourceId && !it.isBuiltIn }
            cfg.copy(profile = detectProfile(updated), sources = updated)
        }
    }

    private fun detectProfile(sources: List<BlocklistSource>): FilterProfile {
        if (sources.any { !it.isBuiltIn && it.enabled }) return FilterProfile.CUSTOM
        val enabledBuiltIn = sources.filter { it.isBuiltIn && it.enabled }.map { it.id }.toSet()
        return when (enabledBuiltIn) {
            DefaultSources.LIGHT_IDS -> FilterProfile.LIGHT
            DefaultSources.BALANCED_IDS -> FilterProfile.BALANCED
            DefaultSources.STRICT_IDS -> FilterProfile.STRICT
            else -> FilterProfile.CUSTOM
        }
    }

    fun exportJson(): String = toJson(current).toString(2)

    fun importJson(rawJson: String): Result<Unit> = runCatching {
        val obj = JSONObject(rawJson)
        val parsed = fromJson(obj)
        synchronized(lock) {
            _config.value = parsed
            saveToDisk(parsed)
        }
    }

    fun exportDomainsTxt(isWhitelist: Boolean): String {
        val rules = if (isWhitelist) current.userWhitelist else current.userBlacklist
        val header = if (isWhitelist) "# NullShield Whitelist Export" else "# NullShield Blacklist Export"
        return buildString {
            appendLine(header)
            for (rule in rules) {
                val base = when (rule.matchType) {
                    RuleMatchType.EXACT -> rule.domain
                    RuleMatchType.SUBDOMAIN -> "*.${rule.domain}"
                    RuleMatchType.WILDCARD -> rule.domain
                    RuleMatchType.REGEX -> "/${rule.domain}/"
                }
                if (rule.note.isNotBlank()) {
                    appendLine("$base # ${rule.note}")
                } else {
                    appendLine(base)
                }
            }
        }
    }

    fun importDomainsTxt(rawText: String, isWhitelist: Boolean): Int {
        val parsed = LinkedHashMap<String, DomainRule>()
        rawText.lineSequence().forEach { line ->
            val notePart = if (line.contains("#")) line.substringAfter("#").trim().take(120) else ""
            val trimmed = line.substringBefore("#").substringBefore("!").trim()
            if (trimmed.isEmpty()) return@forEach
            val includeSub = trimmed.startsWith("*.") || trimmed.startsWith("||")
            val candidate = if (trimmed.startsWith("||") || trimmed.startsWith("@@||")) {
                trimmed.removePrefix("@@||").removePrefix("||").substringBefore("^").substringBefore("$")
            } else {
                trimmed
            }
            val rule = parseUserRule(candidate, includeSub)?.copy(note = notePart) ?: return@forEach
            parsed["${rule.matchType.name}:${rule.domain}"] = rule
        }
        if (parsed.isEmpty()) return 0
        update { cfg ->
            if (isWhitelist) {
                val map = cfg.userWhitelist.associateBy { "${it.matchType.name}:${it.domain}" }.toMutableMap()
                map.putAll(parsed)
                val newBlack = cfg.userBlacklist.filterNot { "${it.matchType.name}:${it.domain}" in parsed.keys }
                cfg.copy(
                    userWhitelist = map.values.sortedBy { it.domain },
                    userBlacklist = newBlack
                )
            } else {
                val map = cfg.userBlacklist.associateBy { "${it.matchType.name}:${it.domain}" }.toMutableMap()
                map.putAll(parsed)
                val newWhite = cfg.userWhitelist.filterNot { "${it.matchType.name}:${it.domain}" in parsed.keys }
                cfg.copy(
                    userBlacklist = map.values.sortedBy { it.domain },
                    userWhitelist = newWhite
                )
            }
        }
        return parsed.size
    }

    private fun loadFromDisk(): AppConfig {
        if (!configFile.exists()) return AppConfig()
        return try {
            val text = configFile.readText(Charsets.UTF_8)
            fromJson(JSONObject(text))
        } catch (_: Exception) {
            AppConfig()
        }
    }

    private fun saveToDisk(cfg: AppConfig) {
        try {
            val tmp = File(context.filesDir, "nullshield_config.json.tmp")
            tmp.writeText(toJson(cfg).toString(2), Charsets.UTF_8)
            if (!tmp.renameTo(configFile)) {
                tmp.copyTo(configFile, overwrite = true)
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    private fun toJson(cfg: AppConfig): JSONObject {
        val obj = JSONObject()
        obj.put("schemaVersion", 9)
        obj.put("profile", cfg.profile.name)
        obj.put("themeId", cfg.themeId)
        obj.put("powerButtonStyleId", cfg.powerButtonStyleId)
        obj.put("powerButtonSpeed", cfg.powerButtonSpeed)
        obj.put("powerButtonIcon", cfg.powerButtonIcon)
        val tldArr = JSONArray()
        cfg.blockedTlds.sorted().forEach { tldArr.put(it) }
        obj.put("blockedTlds", tldArr)
        obj.put("networkProfileAutoEnabled", cfg.networkProfileAutoEnabled)
        obj.put("wifiProfile", cfg.wifiProfile.name)
        obj.put("mobileProfile", cfg.mobileProfile.name)
        obj.put("autoBackupEnabled", cfg.autoBackupEnabled)
        obj.put("autoBackupUri", cfg.autoBackupUri)
        obj.put("lastAutoBackupMs", cfg.lastAutoBackupMs)
        obj.put("unprotectedAutoProtectMin", cfg.unprotectedAutoProtectMin)
        obj.put("blockPunycodeEnabled", cfg.blockPunycodeEnabled)
        obj.put("blockNrdEnabled", cfg.blockNrdEnabled)
        obj.put("dnsRebindingProtection", cfg.dnsRebindingProtection)
        obj.put("dgaSensitivity", cfg.dgaSensitivity.name)
        obj.put("blockAaaaEnabled", cfg.blockAaaaEnabled)
        val appDnsObj = JSONObject()
        cfg.appCustomDnsMap.forEach { (k, v) -> appDnsObj.put(k, v) }
        obj.put("appCustomDnsMap", appDnsObj)
        obj.put("splitHorizonEnabled", cfg.splitHorizonEnabled)
        val shArr = JSONArray(); cfg.splitHorizonDomains.sorted().forEach { shArr.put(it) }
        obj.put("splitHorizonDomains", shArr)
        obj.put("splitHorizonDnsIp", cfg.splitHorizonDnsIp)
        val ppArr = JSONArray(); cfg.privacyPackIds.sorted().forEach { ppArr.put(it) }
        obj.put("privacyPackIds", ppArr)
        obj.put("notifyNewAppsEnabled", cfg.notifyNewAppsEnabled)
        val wlDomArr = JSONArray(); cfg.watchlistDomains.sorted().forEach { wlDomArr.put(it) }
        obj.put("watchlistDomains", wlDomArr)
        val wlAppArr = JSONArray(); cfg.watchlistApps.sorted().forEach { wlAppArr.put(it) }
        obj.put("watchlistApps", wlAppArr)
        obj.put("watchlistNotifyEnabled", cfg.watchlistNotifyEnabled)
        obj.put("logCapacity", cfg.logCapacity)
        obj.put("activeNamedProfileId", cfg.activeNamedProfileId)
        obj.put("appLanguage", cfg.appLanguage)
        obj.put("autoDayNightThemeEnabled", cfg.autoDayNightThemeEnabled)
        obj.put("dayThemeId", cfg.dayThemeId)
        obj.put("nightThemeId", cfg.nightThemeId)
        obj.put("retryStormAutoThrottleEnabled", cfg.retryStormAutoThrottleEnabled)
        val schedAppsArr = JSONArray(); cfg.scheduleAppPackages.sorted().forEach { schedAppsArr.put(it) }
        obj.put("scheduleAppPackages", schedAppsArr)
        val secOrdArr = JSONArray(); cfg.settingsSectionOrder.forEach { secOrdArr.put(it) }
        obj.put("settingsSectionOrder", secOrdArr)
        val hidSecArr = JSONArray(); cfg.hiddenSettingsSections.sorted().forEach { hidSecArr.put(it) }
        obj.put("hiddenSettingsSections", hidSecArr)
        val colSecArr = JSONArray(); cfg.collapsedSettingsSections.sorted().forEach { colSecArr.put(it) }
        obj.put("collapsedSettingsSections", colSecArr)
        obj.put("uiSchemaVersion", cfg.uiSchemaVersion)
        val hidRowArr = JSONArray(); cfg.hiddenSettingsRows.sorted().forEach { hidRowArr.put(it) }
        obj.put("hiddenSettingsRows", hidRowArr)
        val rowOrdObj = JSONObject()
        cfg.settingsRowOrder.forEach { (secKey, list) ->
            val a = JSONArray(); list.forEach { a.put(it) }
            rowOrdObj.put(secKey, a)
        }
        obj.put("settingsRowOrder", rowOrdObj)
        val spArr = JSONArray()
        cfg.savedProfiles.forEach { sp ->
            val po = JSONObject()
            po.put("id", sp.id)
            po.put("name", sp.name)
            po.put("filterProfile", sp.filterProfile.name)
            po.put("upstreamId", sp.upstreamId)
            po.put("fallbackUpstreamId", sp.fallbackUpstreamId)
            val tA = JSONArray(); sp.blockedTlds.forEach { tA.put(it) }; po.put("blockedTlds", tA)
            val kA = JSONArray(); sp.privacyPackIds.forEach { kA.put(it) }; po.put("privacyPackIds", kA)
            po.put("blockPunycodeEnabled", sp.blockPunycodeEnabled)
            po.put("dnsRebindingProtection", sp.dnsRebindingProtection)
            po.put("dgaSensitivity", sp.dgaSensitivity.name)
            po.put("blockAaaaEnabled", sp.blockAaaaEnabled)
            po.put("safeSearchEnabled", sp.safeSearchEnabled)
            po.put("youtubeRestrictedEnabled", sp.youtubeRestrictedEnabled)
            spArr.put(po)
        }
        obj.put("savedProfiles", spArr)
        obj.put("alwaysOnEnabled", cfg.alwaysOnEnabled)
        obj.put("userDesiredActive", cfg.userDesiredActive)
        obj.put("showNotificationStatus", cfg.showNotificationStatus)
        obj.put("sessionStartedAtMs", cfg.sessionStartedAtMs)
        obj.put("autoRecoveryCount", cfg.autoRecoveryCount)
        obj.put("lastRecoveryMs", cfg.lastRecoveryMs)
        obj.put("upstreamId", cfg.upstreamId)
        obj.put("fallbackUpstreamId", cfg.fallbackUpstreamId)
        obj.put("blockMode", cfg.blockMode.name)
        obj.put("swrCacheEnabled", cfg.swrCacheEnabled)
        obj.put("blockHttpsSvcb", cfg.blockHttpsSvcb)
        obj.put("cnameCloakingEnabled", cfg.cnameCloakingEnabled)
        obj.put("antiDohBypassEnabled", cfg.antiDohBypassEnabled)
        obj.put("safeSearchEnabled", cfg.safeSearchEnabled)
        obj.put("youtubeRestrictedEnabled", cfg.youtubeRestrictedEnabled)
        obj.put("scheduleEnabled", cfg.scheduleEnabled)
        obj.put("scheduleStartMinutes", cfg.scheduleStartMinutes)
        obj.put("scheduleEndMinutes", cfg.scheduleEndMinutes)
        obj.put("appLockEnabled", cfg.appLockEnabled)
        obj.put("ipv6Enabled", cfg.ipv6Enabled)
        obj.put("autoStartOnBoot", cfg.autoStartOnBoot)
        obj.put("syncWifiOnly", cfg.syncWifiOnly)
        obj.put("autoSyncListsEnabled", cfg.autoSyncListsEnabled)
        obj.put("autoUpdateAppEnabled", cfg.autoUpdateAppEnabled)
        obj.put("autoPauseCaptivePortal", cfg.autoPauseCaptivePortal)
        obj.put("trustedWifiEnabled", cfg.trustedWifiEnabled)
        obj.put("showHomeBlockRate", cfg.showHomeBlockRate)
        obj.put("showHomeChart24h", cfg.showHomeChart24h)
        obj.put("showHomeActiveDns", cfg.showHomeActiveDns)
        obj.put("showHomeTopInsights", cfg.showHomeTopInsights)
        obj.put("showHomeRecentBlocked", cfg.showHomeRecentBlocked)
        obj.put("batteryBannerDismissed", cfg.batteryBannerDismissed)
        obj.put("updateRepo", cfg.updateRepo)
        obj.put("lastGlobalSyncMs", cfg.lastGlobalSyncMs)
        obj.put("compiledRuleCount", cfg.compiledRuleCount)
        obj.put("lightCompiledRuleCount", cfg.lightCompiledRuleCount)

        val schedArr = JSONArray()
        cfg.scheduleServiceIds.sorted().forEach { schedArr.put(it) }
        obj.put("scheduleServiceIds", schedArr)

        val customDnsArr = JSONArray()
        cfg.customDnsProfiles.forEach { p ->
            val po = JSONObject()
            po.put("id", p.id)
            po.put("name", p.name)
            po.put("protocol", p.protocol.name)
            po.put("endpoint", p.endpoint)
            po.put("tlsHost", p.tlsHost)
            po.put("port", p.port)
            customDnsArr.put(po)
        }
        obj.put("customDnsProfiles", customDnsArr)

        val trustedArr = JSONArray()
        cfg.trustedWifiSsids.sorted().forEach { trustedArr.put(it) }
        obj.put("trustedWifiSsids", trustedArr)

        val qbArr = JSONArray()
        cfg.quickBlockIds.sorted().forEach { qbArr.put(it) }
        obj.put("quickBlockIds", qbArr)

        val rwArr = JSONArray()
        cfg.dnsRewrites.forEach { rw ->
            val ro = JSONObject()
            ro.put("domain", rw.domain)
            ro.put("targetIp", rw.targetIp)
            ro.put("addedAtMs", rw.addedAtMs)
            rwArr.put(ro)
        }
        obj.put("dnsRewrites", rwArr)

        val excludedArr = JSONArray()
        cfg.excludedPackages.sorted().forEach { excludedArr.put(it) }
        obj.put("excludedPackages", excludedArr)

        val lightArr = JSONArray()
        cfg.lightPackages.sorted().forEach { lightArr.put(it) }
        obj.put("lightPackages", lightArr)

        val blockedArr = JSONArray()
        cfg.blockedPackages.sorted().forEach { blockedArr.put(it) }
        obj.put("blockedPackages", blockedArr)

        obj.put("userWhitelist", rulesToJson(cfg.userWhitelist))
        obj.put("userBlacklist", rulesToJson(cfg.userBlacklist))

        val srcArr = JSONArray()
        cfg.sources.forEach { s ->
            val so = JSONObject()
            so.put("id", s.id)
            so.put("name", s.name)
            so.put("url", s.url)
            so.put("enabled", s.enabled)
            so.put("isBuiltIn", s.isBuiltIn)
            so.put("category", s.category.name)
            so.put("description", s.description)
            if (s.etag != null) so.put("etag", s.etag)
            if (s.lastModified != null) so.put("lastModified", s.lastModified)
            so.put("lastSyncMs", s.lastSyncMs)
            so.put("domainCount", s.domainCount)
            so.put("uniqueAddedCount", s.uniqueAddedCount)
            so.put("duplicateCount", s.duplicateCount)
            if (s.lastError != null) so.put("lastError", s.lastError)
            srcArr.put(so)
        }
        obj.put("sources", srcArr)
        return obj
    }

    private fun rulesToJson(rules: List<DomainRule>): JSONArray {
        val arr = JSONArray()
        rules.forEach { r ->
            val ro = JSONObject()
            ro.put("domain", r.domain)
            ro.put("includeSubdomains", r.includeSubdomains)
            ro.put("matchType", r.matchType.name)
            ro.put("addedAtMs", r.addedAtMs)
            if (r.note.isNotBlank()) ro.put("note", r.note)
            if (r.expiresAtMs > 0L) ro.put("expiresAtMs", r.expiresAtMs)
            arr.put(ro)
        }
        return arr
    }

    private fun fromJson(obj: JSONObject): AppConfig {
        val defaultSources = DefaultSources.createDefaultList()
        val parsedSources = mutableListOf<BlocklistSource>()
        val srcArr = obj.optJSONArray("sources")
        if (srcArr != null && srcArr.length() > 0) {
            val savedById = LinkedHashMap<String, BlocklistSource>()
            for (i in 0 until srcArr.length()) {
                val so = srcArr.optJSONObject(i) ?: continue
                val id = so.optString("id").takeIf { it.isNotBlank() } ?: continue
                val isBuiltIn = so.optBoolean("isBuiltIn", false)
                val cat = runCatching {
                    SourceCategory.valueOf(so.optString("category", if (isBuiltIn) "ADS" else "CUSTOM"))
                }.getOrDefault(if (isBuiltIn) SourceCategory.ADS else SourceCategory.CUSTOM)
                savedById[id] = BlocklistSource(
                    id = id,
                    name = so.optString("name", id),
                    url = so.optString("url", ""),
                    enabled = so.optBoolean("enabled", false),
                    isBuiltIn = isBuiltIn,
                    category = cat,
                    description = so.optString("description", ""),
                    etag = if (so.has("etag")) so.optString("etag") else null,
                    lastModified = if (so.has("lastModified")) so.optString("lastModified") else null,
                    lastSyncMs = so.optLong("lastSyncMs", 0L),
                    domainCount = so.optInt("domainCount", 0),
                    uniqueAddedCount = so.optInt("uniqueAddedCount", 0),
                    duplicateCount = so.optInt("duplicateCount", 0),
                    lastError = if (so.has("lastError")) so.optString("lastError") else null
                )
            }
            val builtInIds = HashSet<String>(defaultSources.size)
            for (def in defaultSources) {
                builtInIds.add(def.id)
                val saved = savedById[def.id]
                if (saved != null) {
                    parsedSources.add(
                        saved.copy(
                            name = def.name,
                            url = def.url,
                            isBuiltIn = true,
                            category = def.category,
                            description = def.description
                        )
                    )
                } else {
                    parsedSources.add(def.copy(enabled = false))
                }
            }
            // Append user custom sources at the end
            for ((id, saved) in savedById) {
                if (id !in builtInIds) {
                    parsedSources.add(saved.copy(isBuiltIn = false, category = SourceCategory.CUSTOM))
                }
            }
        } else {
            parsedSources.addAll(defaultSources)
        }

        val customProfiles = mutableListOf<CustomDnsProfile>()
        val cpArr = obj.optJSONArray("customDnsProfiles")
        if (cpArr != null) {
            for (i in 0 until cpArr.length()) {
                val po = cpArr.optJSONObject(i) ?: continue
                val id = po.optString("id").takeIf { it.isNotBlank() } ?: continue
                val ep = po.optString("endpoint").takeIf { it.isNotBlank() } ?: continue
                customProfiles.add(
                    CustomDnsProfile(
                        id = id,
                        name = po.optString("name", "Custom DNS"),
                        protocol = runCatching { DnsProtocol.valueOf(po.optString("protocol", "DOH")) }.getOrDefault(DnsProtocol.DOH),
                        endpoint = ep,
                        tlsHost = po.optString("tlsHost", ""),
                        port = po.optInt("port", 853)
                    )
                )
            }
        }

        var upstreamId = obj.optString("upstreamId", "cloudflare_doh")
        // One-way migration for older v1.0-v1.3 JSON backups that used single "custom" upstream
        if (upstreamId == "custom" && customProfiles.isEmpty()) {
            val legacyEndpoint = obj.optString("customUpstreamEndpoint", "").trim()
            if (legacyEndpoint.isNotBlank()) {
                val legacyProto = runCatching {
                    DnsProtocol.valueOf(obj.optString("customUpstreamProtocol", "DOH"))
                }.getOrDefault(DnsProtocol.DOH)
                val migratedId = "custom_migrated"
                customProfiles.add(
                    CustomDnsProfile(
                        id = migratedId,
                        name = "Custom ${legacyProto.name}",
                        protocol = legacyProto,
                        endpoint = legacyEndpoint,
                        tlsHost = obj.optString("customUpstreamHost", ""),
                        port = obj.optInt("customUpstreamPort", 853)
                    )
                )
                upstreamId = migratedId
            } else {
                upstreamId = "cloudflare_doh"
            }
        }

        val excluded = readStringSet(obj.optJSONArray("excludedPackages"))
        val blocked = readStringSet(obj.optJSONArray("blockedPackages")) - excluded
        val light = readStringSet(obj.optJSONArray("lightPackages")) - excluded - blocked
        val trustedSsids = readStringSet(obj.optJSONArray("trustedWifiSsids"))
        val quickBlockIds = readStringSet(obj.optJSONArray("quickBlockIds"))
        val scheduleServiceIds = readStringSet(obj.optJSONArray("scheduleServiceIds"))

        val rewrites = mutableListOf<DnsRewriteRule>()
        val rwArr = obj.optJSONArray("dnsRewrites")
        if (rwArr != null) {
            for (i in 0 until rwArr.length()) {
                val ro = rwArr.optJSONObject(i) ?: continue
                val dom = normalizeDomain(ro.optString("domain")) ?: continue
                val ip = normalizeIpLiteral(ro.optString("targetIp")) ?: continue
                rewrites.add(DnsRewriteRule(dom, ip, ro.optLong("addedAtMs", System.currentTimeMillis())))
            }
        }

        return AppConfig(
            profile = runCatching { FilterProfile.valueOf(obj.optString("profile", "BALANCED")) }.getOrDefault(FilterProfile.BALANCED),
            themeId = run {
                val rawSchema = obj.optInt("uiSchemaVersion", 3)
                val rawTheme = obj.optString("themeId", "bento_modern_dark").ifBlank { "bento_modern_dark" }
                if (rawSchema < 4) {
                    if (rawTheme.startsWith("white_")) "bento_modern_light" else "bento_modern_dark"
                } else {
                    rawTheme
                }
            },
            powerButtonStyleId = obj.optString("powerButtonStyleId", "titan_core").ifBlank { "cyber_radar" },
            powerButtonSpeed = obj.optString("powerButtonSpeed", "normal").ifBlank { "normal" },
            powerButtonIcon = obj.optString("powerButtonIcon", "power").ifBlank { "power" },
            blockedTlds = readStringSet(obj.optJSONArray("blockedTlds")).mapNotNull { normalizeTld(it) }.toSet(),
            networkProfileAutoEnabled = obj.optBoolean("networkProfileAutoEnabled", false),
            wifiProfile = runCatching { FilterProfile.valueOf(obj.optString("wifiProfile", FilterProfile.BALANCED.name)) }.getOrDefault(FilterProfile.BALANCED),
            mobileProfile = runCatching { FilterProfile.valueOf(obj.optString("mobileProfile", FilterProfile.STRICT.name)) }.getOrDefault(FilterProfile.STRICT),
            autoBackupEnabled = obj.optBoolean("autoBackupEnabled", false),
            autoBackupUri = obj.optString("autoBackupUri", ""),
            lastAutoBackupMs = obj.optLong("lastAutoBackupMs", 0L),
            unprotectedAutoProtectMin = obj.optInt("unprotectedAutoProtectMin", 0).coerceIn(0, 240),
            blockPunycodeEnabled = obj.optBoolean("blockPunycodeEnabled", true),
            blockNrdEnabled = obj.optBoolean("blockNrdEnabled", false),
            dnsRebindingProtection = obj.optBoolean("dnsRebindingProtection", true),
            dgaSensitivity = runCatching { DgaSensitivity.valueOf(obj.optString("dgaSensitivity", DgaSensitivity.OFF.name)) }.getOrDefault(DgaSensitivity.OFF),
            blockAaaaEnabled = obj.optBoolean("blockAaaaEnabled", false),
            appCustomDnsMap = readStringMap(obj.optJSONObject("appCustomDnsMap")),
            splitHorizonEnabled = obj.optBoolean("splitHorizonEnabled", false),
            splitHorizonDomains = readStringSet(obj.optJSONArray("splitHorizonDomains")).ifEmpty { setOf("local", "lan", "home") },
            splitHorizonDnsIp = obj.optString("splitHorizonDnsIp", ""),
            privacyPackIds = readStringSet(obj.optJSONArray("privacyPackIds")),
            notifyNewAppsEnabled = obj.optBoolean("notifyNewAppsEnabled", true),
            watchlistDomains = readStringSet(obj.optJSONArray("watchlistDomains")),
            watchlistApps = readStringSet(obj.optJSONArray("watchlistApps")),
            watchlistNotifyEnabled = obj.optBoolean("watchlistNotifyEnabled", true),
            logCapacity = obj.optInt("logCapacity", 500).let { if (it in setOf(500, 2000, 5000)) it else 500 },
            savedProfiles = parseSavedProfiles(obj.optJSONArray("savedProfiles")),
            activeNamedProfileId = obj.optString("activeNamedProfileId", ""),
            appLanguage = obj.optString("appLanguage", "en").let { if (it == "hr") "hr" else "en" },
            autoDayNightThemeEnabled = obj.optBoolean("autoDayNightThemeEnabled", false),
            dayThemeId = if (obj.optInt("uiSchemaVersion", 3) < 4) "bento_modern_light" else obj.optString("dayThemeId", "bento_modern_light").ifBlank { "bento_modern_light" },
            nightThemeId = if (obj.optInt("uiSchemaVersion", 3) < 4) "bento_modern_dark" else obj.optString("nightThemeId", "bento_modern_dark").ifBlank { "bento_modern_dark" },
            retryStormAutoThrottleEnabled = obj.optBoolean("retryStormAutoThrottleEnabled", true),
            scheduleAppPackages = readStringSet(obj.optJSONArray("scheduleAppPackages")),
            settingsSectionOrder = readStringList(obj.optJSONArray("settingsSectionOrder")),
            hiddenSettingsSections = readStringSet(obj.optJSONArray("hiddenSettingsSections")),
            collapsedSettingsSections = if (obj.optInt("uiSchemaVersion", 3) < 4) {
                setOf("always_on", "oem_guide", "dns", "diagnostics", "backup", "updates")
            } else {
                readStringSet(obj.optJSONArray("collapsedSettingsSections"))
            },
            uiSchemaVersion = 4,
            hiddenSettingsRows = readStringSet(obj.optJSONArray("hiddenSettingsRows")),
            settingsRowOrder = readStringListMap(obj.optJSONObject("settingsRowOrder")),
            alwaysOnEnabled = obj.optBoolean("alwaysOnEnabled", true),
            userDesiredActive = obj.optBoolean("userDesiredActive", false),
            showNotificationStatus = obj.optBoolean("showNotificationStatus", true),
            sessionStartedAtMs = obj.optLong("sessionStartedAtMs", 0L),
            autoRecoveryCount = obj.optInt("autoRecoveryCount", 0).coerceAtLeast(0),
            lastRecoveryMs = obj.optLong("lastRecoveryMs", 0L),
            upstreamId = upstreamId,
            fallbackUpstreamId = obj.optString("fallbackUpstreamId", "cloudflare_udp"),
            customDnsProfiles = customProfiles.sortedBy { it.name.lowercase(Locale.ROOT) },
            blockMode = runCatching { BlockMode.valueOf(obj.optString("blockMode", "ZERO_IP")) }.getOrDefault(BlockMode.ZERO_IP),
            swrCacheEnabled = obj.optBoolean("swrCacheEnabled", true),
            blockHttpsSvcb = obj.optBoolean("blockHttpsSvcb", false),
            cnameCloakingEnabled = obj.optBoolean("cnameCloakingEnabled", true),
            antiDohBypassEnabled = obj.optBoolean("antiDohBypassEnabled", true),
            safeSearchEnabled = obj.optBoolean("safeSearchEnabled", false),
            youtubeRestrictedEnabled = obj.optBoolean("youtubeRestrictedEnabled", false),
            scheduleEnabled = obj.optBoolean("scheduleEnabled", false),
            scheduleStartMinutes = obj.optInt("scheduleStartMinutes", 22 * 60).coerceIn(0, 1439),
            scheduleEndMinutes = obj.optInt("scheduleEndMinutes", 7 * 60).coerceIn(0, 1439),
            scheduleServiceIds = scheduleServiceIds,
            appLockEnabled = obj.optBoolean("appLockEnabled", false),
            ipv6Enabled = obj.optBoolean("ipv6Enabled", true),
            autoStartOnBoot = obj.optBoolean("autoStartOnBoot", true),
            syncWifiOnly = obj.optBoolean("syncWifiOnly", true),
            autoSyncListsEnabled = obj.optBoolean("autoSyncListsEnabled", true),
            autoUpdateAppEnabled = obj.optBoolean("autoUpdateAppEnabled", true),
            autoPauseCaptivePortal = obj.optBoolean("autoPauseCaptivePortal", true),
            trustedWifiEnabled = obj.optBoolean("trustedWifiEnabled", false),
            trustedWifiSsids = trustedSsids,
            quickBlockIds = quickBlockIds,
            dnsRewrites = rewrites.sortedBy { it.domain },
            excludedPackages = excluded,
            lightPackages = light,
            blockedPackages = blocked,
            userWhitelist = parseRules(obj.optJSONArray("userWhitelist")),
            userBlacklist = parseRules(obj.optJSONArray("userBlacklist")),
            sources = parsedSources,
            showHomeBlockRate = obj.optBoolean("showHomeBlockRate", true),
            showHomeChart24h = obj.optBoolean("showHomeChart24h", true),
            showHomeActiveDns = obj.optBoolean("showHomeActiveDns", true),
            showHomeTopInsights = obj.optBoolean("showHomeTopInsights", true),
            showHomeRecentBlocked = obj.optBoolean("showHomeRecentBlocked", true),
            batteryBannerDismissed = obj.optBoolean("batteryBannerDismissed", false),
            updateRepo = obj.optString("updateRepo", "AndrejXX/AdBlocker").ifBlank { "AndrejXX/AdBlocker" },
            lastGlobalSyncMs = obj.optLong("lastGlobalSyncMs", 0L),
            compiledRuleCount = obj.optInt("compiledRuleCount", 0),
            lightCompiledRuleCount = obj.optInt("lightCompiledRuleCount", 0)
        )
    }

    private fun readStringSet(arr: JSONArray?): Set<String> {
        if (arr == null) return emptySet()
        val set = mutableSetOf<String>()
        for (i in 0 until arr.length()) {
            val s = arr.optString(i)
            if (s.isNotBlank()) set.add(s)
        }
        return set
    }

    private fun readStringMap(obj: JSONObject?): Map<String, String> {
        if (obj == null) return emptyMap()
        val map = LinkedHashMap<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.optString(k, "")
            if (k.isNotBlank() && v.isNotBlank()) map[k] = v
        }
        return map
    }

    private fun readStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optString(i)
            if (s.isNotBlank() && s !in out) out.add(s)
        }
        return out
    }

    private fun readStringListMap(obj: JSONObject?): Map<String, List<String>> {
        if (obj == null) return emptyMap()
        val map = LinkedHashMap<String, List<String>>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val list = readStringList(obj.optJSONArray(k))
            if (k.isNotBlank() && list.isNotEmpty()) map[k] = list
        }
        return map
    }

    private fun parseSavedProfiles(arr: JSONArray?): List<SavedConfigProfile> {
        if (arr == null) return emptyList()
        val list = mutableListOf<SavedConfigProfile>()
        for (i in 0 until arr.length()) {
            val po = arr.optJSONObject(i) ?: continue
            val id = po.optString("id", "").trim()
            val name = po.optString("name", "").trim()
            if (id.isEmpty() || name.isEmpty()) continue
            list.add(
                SavedConfigProfile(
                    id = id,
                    name = name,
                    filterProfile = runCatching { FilterProfile.valueOf(po.optString("filterProfile", "BALANCED")) }.getOrDefault(FilterProfile.BALANCED),
                    upstreamId = po.optString("upstreamId", "cloudflare_doh"),
                    fallbackUpstreamId = po.optString("fallbackUpstreamId", "cloudflare_udp"),
                    blockedTlds = readStringSet(po.optJSONArray("blockedTlds")).mapNotNull { normalizeTld(it) }.toSet(),
                    privacyPackIds = readStringSet(po.optJSONArray("privacyPackIds")),
                    blockPunycodeEnabled = po.optBoolean("blockPunycodeEnabled", true),
                    dnsRebindingProtection = po.optBoolean("dnsRebindingProtection", true),
                    dgaSensitivity = runCatching { DgaSensitivity.valueOf(po.optString("dgaSensitivity", "OFF")) }.getOrDefault(DgaSensitivity.OFF),
                    blockAaaaEnabled = po.optBoolean("blockAaaaEnabled", false),
                    safeSearchEnabled = po.optBoolean("safeSearchEnabled", false),
                    youtubeRestrictedEnabled = po.optBoolean("youtubeRestrictedEnabled", false)
                )
            )
        }
        return list
    }

    private fun parseRules(arr: JSONArray?): List<DomainRule> {
        if (arr == null) return emptyList()
        val list = mutableListOf<DomainRule>()
        for (i in 0 until arr.length()) {
            val ro = arr.optJSONObject(i) ?: continue
            val rawDom = ro.optString("domain", "").trim()
            if (rawDom.isEmpty()) continue
            val incSub = ro.optBoolean("includeSubdomains", true)
            val mType = if (ro.has("matchType")) {
                runCatching { RuleMatchType.valueOf(ro.optString("matchType")) }.getOrElse {
                    if (incSub) RuleMatchType.SUBDOMAIN else RuleMatchType.EXACT
                }
            } else {
                if (incSub) RuleMatchType.SUBDOMAIN else RuleMatchType.EXACT
            }
            val added = ro.optLong("addedAtMs", System.currentTimeMillis())
            val note = ro.optString("note", "").trim().take(120)
            val exp = ro.optLong("expiresAtMs", 0L)
            when (mType) {
                RuleMatchType.REGEX -> {
                    if (runCatching { Regex(rawDom, RegexOption.IGNORE_CASE) }.isSuccess) {
                        list.add(DomainRule(rawDom, false, RuleMatchType.REGEX, added, note, exp))
                    }
                }
                RuleMatchType.WILDCARD -> {
                    if (rawDom.contains('*') && rawDom.length in 2..253) {
                        list.add(DomainRule(rawDom.lowercase(Locale.ROOT), false, RuleMatchType.WILDCARD, added, note, exp))
                    }
                }
                RuleMatchType.EXACT, RuleMatchType.SUBDOMAIN -> {
                    val dom = normalizeDomain(rawDom) ?: continue
                    list.add(DomainRule(dom, mType == RuleMatchType.SUBDOMAIN, mType, added, note, exp))
                }
            }
        }
        return list.sortedBy { it.domain }
    }

    companion object {
        private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

        fun parseUserRule(raw: String, includeSubdomains: Boolean): DomainRule? {
            val s = raw.trim()
            if (s.isEmpty() || s.length > 253) return null

            val regexBody = when {
                s.startsWith("/") && s.endsWith("/") && s.length > 2 -> s.substring(1, s.length - 1).trim()
                s.startsWith("regex:", ignoreCase = true) -> s.substring(6).trim()
                else -> null
            }
            if (regexBody != null) {
                if (regexBody.isEmpty()) return null
                return if (runCatching { Regex(regexBody, RegexOption.IGNORE_CASE) }.isSuccess) {
                    DomainRule(
                        domain = regexBody,
                        includeSubdomains = false,
                        matchType = RuleMatchType.REGEX,
                        addedAtMs = System.currentTimeMillis()
                    )
                } else {
                    null
                }
            }

            val lower = s.lowercase(Locale.ROOT)
            if (lower.startsWith("*.") && !lower.substring(2).contains('*')) {
                val dom = normalizeDomain(lower.substring(2)) ?: return null
                return DomainRule(dom, includeSubdomains = true, matchType = RuleMatchType.SUBDOMAIN)
            }

            if (lower.contains('*')) {
                val clean = lower.trim()
                if (clean.length < 2 || clean.all { it == '*' || it == '.' }) return null
                val validChars = clean.all { c ->
                    (c in 'a'..'z') || (c in '0'..'9') || c == '.' || c == '-' || c == '_' || c == '*'
                }
                if (!validChars) return null
                return DomainRule(clean, includeSubdomains = false, matchType = RuleMatchType.WILDCARD)
            }

            val dom = normalizeDomain(lower) ?: return null
            return DomainRule(
                domain = dom,
                includeSubdomains = includeSubdomains,
                matchType = if (includeSubdomains) RuleMatchType.SUBDOMAIN else RuleMatchType.EXACT
            )
        }

        fun normalizeTld(raw: String): String? {
            val s = raw.trim().trimStart('.').trimEnd('.').lowercase(Locale.ROOT)
            if (s.length !in 2..24) return null
            if (!s.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }) return null
            if (s.startsWith('-') || s.endsWith('-')) return null
            return s
        }

        fun normalizeDomain(raw: String): String? {
            var s = raw.trim().lowercase(Locale.ROOT)
            if (s.isEmpty()) return null
            if (s.startsWith("http://")) s = s.removePrefix("http://")
            if (s.startsWith("https://")) s = s.removePrefix("https://")
            s = s.substringBefore("/").substringBefore("?").substringBefore(":")
            s = s.removePrefix("*.").trim('.')
            if (s.length < 3 || s.length > 253 || !s.contains('.')) return null
            for (c in s) {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '.' || c == '-' || c == '_'
                if (!ok) return null
            }
            if (s.contains("..")) return null
            return s
        }

        fun normalizeIpLiteral(raw: String): String? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            val looksIpv4 = IPV4_REGEX.matches(s)
            val looksIpv6 = s.contains(':') && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
            if (!looksIpv4 && !looksIpv6) return null
            return try {
                InetAddress.getByName(s).hostAddress
            } catch (_: Exception) {
                null
            }
        }
    }
}
