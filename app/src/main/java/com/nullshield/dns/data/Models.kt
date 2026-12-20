package com.nullshield.dns.data

enum class BlockMode {
    ZERO_IP,
    NXDOMAIN
}

enum class DnsProtocol {
    DOH,
    DOT,
    UDP
}

enum class FilterProfile {
    LIGHT,
    BALANCED,
    STRICT,
    CUSTOM
}

enum class AppDnsPolicy {
    FILTER,
    BYPASS,
    BLOCK_ALL
}

enum class RuleMatchType {
    EXACT,
    SUBDOMAIN,
    WILDCARD,
    REGEX
}

enum class AccentColor(
    val displayName: String,
    val primaryHex: Int,
    val dimHex: Int,
    val containerHex: Int
) {
    GREEN("Green", 0xFF39D353.toInt(), 0xFF238636.toInt(), 0xFF163822.toInt()),
    BLUE("Blue", 0xFF4285F4.toInt(), 0xFF1A73E8.toInt(), 0xFF172B4D.toInt()),
    PURPLE("Purple", 0xFFA855F7.toInt(), 0xFF7C3AED.toInt(), 0xFF2A1842.toInt()),
    ORANGE("Orange", 0xFFF97316.toInt(), 0xFFEA580C.toInt(), 0xFF3A1F0B.toInt()),
    PINK("Pink", 0xFFEC4899.toInt(), 0xFFDB2777.toInt(), 0xFF3B152A.toInt()),
    TEAL("Teal", 0xFF14B8A6.toInt(), 0xFF0D9488.toInt(), 0xFF103431.toInt()),
    GREY("Grey", 0xFFBDBDBD.toInt(), 0xFF9E9E9E.toInt(), 0xFF2A2F36.toInt())
}

enum class DnsAction {
    BLOCKED,
    ALLOWED
}

enum class DnsReason {
    TEMP_ALLOW,
    USER_WHITELIST,
    USER_BLACKLIST,
    APP_BLOCKED,
    HTTPS_SVCB_BLOCK,
    ANTI_DOH_BYPASS,
    QUICK_BLOCK,
    SCHEDULE_BLOCK,
    SAFESEARCH,
    CNAME_CLOAK,
    DNS_REWRITE,
    BLOCKLIST,
    LIST_EXCEPTION,
    CACHE,
    CACHE_STALE,
    FALLBACK_DNS,
    DEFAULT,
    PAUSED,
    TRUSTED_WIFI,
    CAPTIVE_PORTAL,
    UPSTREAM_ERROR
}

enum class VpnStatus {
    INACTIVE,
    ACTIVE,
    PAUSED
}

data class CustomDnsProfile(
    val id: String,
    val name: String,
    val protocol: DnsProtocol,
    val endpoint: String,
    val tlsHost: String = "",
    val port: Int = 53
) {
    fun toUpstreamPreset(): UpstreamPreset = UpstreamPreset(
        id = id,
        name = "$name (${protocol.name})",
        shortName = name,
        protocol = protocol,
        endpoint = endpoint,
        tlsHost = tlsHost,
        port = port
    )
}

data class UpstreamPreset(
    val id: String,
    val name: String,
    val shortName: String,
    val protocol: DnsProtocol,
    val endpoint: String,
    val tlsHost: String = "",
    val port: Int = 53
)

object UpstreamPresets {
    const val NONE_ID = "none"

    val ALL: List<UpstreamPreset> = listOf(
        UpstreamPreset(
            id = "cloudflare_doh",
            name = "Cloudflare DoH (1.1.1.1)",
            shortName = "Cloudflare DoH",
            protocol = DnsProtocol.DOH,
            endpoint = "https://cloudflare-dns.com/dns-query"
        ),
        UpstreamPreset(
            id = "cloudflare_dot",
            name = "Cloudflare DoT (1.1.1.1:853)",
            shortName = "Cloudflare DoT",
            protocol = DnsProtocol.DOT,
            endpoint = "1.1.1.1",
            tlsHost = "one.one.one.one",
            port = 853
        ),
        UpstreamPreset(
            id = "cloudflare_udp",
            name = "Cloudflare UDP (1.1.1.1:53)",
            shortName = "Cloudflare UDP",
            protocol = DnsProtocol.UDP,
            endpoint = "1.1.1.1",
            port = 53
        ),
        UpstreamPreset(
            id = "quad9_doh",
            name = "Quad9 DoH (9.9.9.9)",
            shortName = "Quad9 DoH",
            protocol = DnsProtocol.DOH,
            endpoint = "https://dns.quad9.net/dns-query"
        ),
        UpstreamPreset(
            id = "quad9_dot",
            name = "Quad9 DoT (9.9.9.9:853)",
            shortName = "Quad9 DoT",
            protocol = DnsProtocol.DOT,
            endpoint = "9.9.9.9",
            tlsHost = "dns.quad9.net",
            port = 853
        ),
        UpstreamPreset(
            id = "quad9_udp",
            name = "Quad9 UDP (9.9.9.9:53)",
            shortName = "Quad9 UDP",
            protocol = DnsProtocol.UDP,
            endpoint = "9.9.9.9",
            port = 53
        ),
        UpstreamPreset(
            id = "mullvad_doh",
            name = "Mullvad DoH (Unfiltered)",
            shortName = "Mullvad DoH",
            protocol = DnsProtocol.DOH,
            endpoint = "https://dns.mullvad.net/dns-query"
        ),
        UpstreamPreset(
            id = "mullvad_base_doh",
            name = "Mullvad Base DoH (Adblock)",
            shortName = "Mullvad Base",
            protocol = DnsProtocol.DOH,
            endpoint = "https://base.dns.mullvad.net/dns-query"
        ),
        UpstreamPreset(
            id = "adguard_doh",
            name = "AdGuard DNS DoH",
            shortName = "AdGuard DoH",
            protocol = DnsProtocol.DOH,
            endpoint = "https://dns.adguard-dns.com/dns-query"
        )
    )

    fun allAvailable(config: AppConfig): List<UpstreamPreset> {
        return ALL + config.customDnsProfiles.map { it.toUpstreamPreset() }
    }

    fun resolve(config: AppConfig): UpstreamPreset {
        config.customDnsProfiles.firstOrNull { it.id == config.upstreamId }?.let {
            return it.toUpstreamPreset()
        }
        return ALL.firstOrNull { it.id == config.upstreamId } ?: ALL.first()
    }

    fun resolveFallback(config: AppConfig): UpstreamPreset? {
        val id = config.fallbackUpstreamId
        if (id.isBlank() || id == NONE_ID || id == config.upstreamId) return null
        config.customDnsProfiles.firstOrNull { it.id == id }?.let {
            return it.toUpstreamPreset()
        }
        return ALL.firstOrNull { it.id == id }
    }
}

object SafeSearchCatalog {
    const val GOOGLE_SAFE_IP = "216.239.38.120"
    const val BING_SAFE_IP = "204.79.197.220"
    const val DDG_SAFE_IP = "52.142.124.215"
    const val YOUTUBE_RESTRICT_IP = "216.239.38.120"

    val GOOGLE_DOMAINS = setOf(
        "google.com", "www.google.com", "google.hr", "www.google.hr",
        "google.de", "www.google.de", "google.co.uk", "www.google.co.uk",
        "google.at", "www.google.at", "google.si", "www.google.si"
    )
    val BING_DOMAINS = setOf("bing.com", "www.bing.com")
    val DDG_DOMAINS = setOf("duckduckgo.com", "www.duckduckgo.com")
    val YOUTUBE_DOMAINS = setOf(
        "youtube.com", "www.youtube.com", "m.youtube.com",
        "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"
    )
}

object AntiDohDomains {
    val DOMAINS: Set<String> = setOf(
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "dns.adguard-dns.com",
        "dns.adguard.com",
        "doh.cleanbrowsing.org",
        "dns.mullvad.net",
        "base.dns.mullvad.net",
        "freedns.controld.com",
        "dns.alidns.com",
        "doh.pub"
    )
}

data class QuickBlockService(
    val id: String,
    val name: String,
    val subtitle: String,
    val domains: Set<String>
)

object QuickBlockCatalog {
    val ALL: List<QuickBlockService> = listOf(
        QuickBlockService(
            id = "tiktok",
            name = "TikTok",
            subtitle = "ByteDance video & tracker domains",
            domains = setOf(
                "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly",
                "byteoversea.com", "ibytedtos.com", "ttwstatic.com", "tiktokcdn-eu.com",
                "tiktokcdn-us.com", "bytedance.com"
            )
        ),
        QuickBlockService(
            id = "meta",
            name = "Meta (Facebook & Instagram)",
            subtitle = "Facebook, Instagram & Meta trackers",
            domains = setOf(
                "facebook.com", "fbcdn.net", "fbsbx.com", "fb.com", "fb.me",
                "instagram.com", "cdninstagram.com", "meta.com", "atdmt.com"
            )
        ),
        QuickBlockService(
            id = "oem_xiaomi",
            name = "Xiaomi / HyperOS Telemetry",
            subtitle = "MIUI & HyperOS ads, metrics & analytics",
            domains = setOf(
                "tracking.miui.com", "tracking.intl.miui.com", "data.mistat.xiaomi.com",
                "data.mistat.intl.xiaomi.com", "data.mistat.rus.xiaomi.com",
                "sdkconfig.ad.xiaomi.com", "sdkconfig.ad.intl.xiaomi.com",
                "globalapi.ad.xiaomi.com", "ad.xiaomi.com", "api.ad.xiaomi.com",
                "sa.api.intl.miui.com", "diagnosis.ad.xiaomi.com", "mazu.sec.miui.com"
            )
        ),
        QuickBlockService(
            id = "oem_samsung",
            name = "Samsung Telemetry & Ads",
            subtitle = "Samsung metrics, Bixby & ad endpoints",
            domains = setOf(
                "samsungads.com", "smetrics.samsung.com", "nmetrics.samsung.com",
                "analytics-api.samsunghealthcn.com", "config.samsungads.com",
                "gpm.samsungqbe.com", "samsungcloudsolution.com", "d179kwmlpc4o47.cloudfront.net"
            )
        ),
        QuickBlockService(
            id = "gambling",
            name = "Gambling & Betting",
            subtitle = "Major international & regional betting sites",
            domains = setOf(
                "bet365.com", "1xbet.com", "betway.com", "bwin.com", "pokerstars.com",
                "888casino.com", "unibet.com", "williamhill.com", "draftkings.com",
                "fanduel.com", "supersport.hr", "psk.hr", "germaniasport.hr",
                "admiral.hr", "favbet.hr", "mozzartbet.com"
            )
        ),
        QuickBlockService(
            id = "adult",
            name = "Adult Content",
            subtitle = "Major adult streaming & cam platforms",
            domains = setOf(
                "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
                "redtube.com", "youporn.com", "onlyfans.com", "chaturbate.com",
                "stripchat.com", "bongacams.com", "spankbang.com"
            )
        )
    )

    fun byId(id: String): QuickBlockService? = ALL.firstOrNull { it.id == id }
}

data class BlocklistSource(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean,
    val isBuiltIn: Boolean = true,
    val etag: String? = null,
    val lastModified: String? = null,
    val lastSyncMs: Long = 0L,
    val domainCount: Int = 0,
    val uniqueAddedCount: Int = 0,
    val duplicateCount: Int = 0,
    val lastError: String? = null
)

object DefaultSources {
    const val ID_HAGEZI_MULTI = "hagezi_multi"
    const val ID_OISD_SMALL = "oisd_small"
    const val ID_STEVENBLACK = "stevenblack"
    const val ID_PETER_LOWE = "peter_lowe"
    const val ID_HAGEZI_PRO = "hagezi_pro"
    const val ID_OISD_BIG = "oisd_big"
    const val ID_ADGUARD_DNS = "adguard_dns"

    val LIGHT_IDS = setOf(ID_STEVENBLACK, ID_PETER_LOWE)
    val BALANCED_IDS = setOf(ID_HAGEZI_MULTI, ID_OISD_SMALL)
    val STRICT_IDS = setOf(ID_HAGEZI_PRO, ID_OISD_BIG, ID_ADGUARD_DNS)

    fun createDefaultList(): List<BlocklistSource> = listOf(
        BlocklistSource(
            id = ID_HAGEZI_MULTI,
            name = "HaGeZi Multi Normal",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
            enabled = true,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_OISD_SMALL,
            name = "OISD Small",
            url = "https://small.oisd.nl/",
            enabled = true,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_STEVENBLACK,
            name = "StevenBlack Unified Hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            enabled = false,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_PETER_LOWE,
            name = "Peter Lowe Adservers",
            url = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            enabled = false,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_HAGEZI_PRO,
            name = "HaGeZi Multi Pro",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            enabled = false,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_OISD_BIG,
            name = "OISD Big",
            url = "https://big.oisd.nl/",
            enabled = false,
            isBuiltIn = true
        ),
        BlocklistSource(
            id = ID_ADGUARD_DNS,
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            enabled = false,
            isBuiltIn = true
        )
    )
}

data class DomainRule(
    val domain: String,
    val includeSubdomains: Boolean = true,
    val matchType: RuleMatchType = if (includeSubdomains) RuleMatchType.SUBDOMAIN else RuleMatchType.EXACT,
    val addedAtMs: Long = System.currentTimeMillis()
)

data class DnsRewriteRule(
    val domain: String,
    val targetIp: String,
    val addedAtMs: Long = System.currentTimeMillis()
)

data class AppConfig(
    val profile: FilterProfile = FilterProfile.BALANCED,
    val accentColor: AccentColor = AccentColor.GREEN,
    val upstreamId: String = "cloudflare_doh",
    val fallbackUpstreamId: String = "cloudflare_udp",
    val customDnsProfiles: List<CustomDnsProfile> = emptyList(),
    val blockMode: BlockMode = BlockMode.ZERO_IP,
    val swrCacheEnabled: Boolean = true,
    val blockHttpsSvcb: Boolean = false,
    val cnameCloakingEnabled: Boolean = true,
    val antiDohBypassEnabled: Boolean = false,
    val safeSearchEnabled: Boolean = false,
    val youtubeRestrictedEnabled: Boolean = false,
    val scheduleEnabled: Boolean = false,
    val scheduleStartMinutes: Int = 22 * 60,
    val scheduleEndMinutes: Int = 7 * 60,
    val scheduleServiceIds: Set<String> = emptySet(),
    val appLockEnabled: Boolean = false,
    val ipv6Enabled: Boolean = true,
    val autoStartOnBoot: Boolean = true,
    val syncWifiOnly: Boolean = true,
    val autoPauseCaptivePortal: Boolean = true,
    val trustedWifiEnabled: Boolean = false,
    val trustedWifiSsids: Set<String> = emptySet(),
    val quickBlockIds: Set<String> = emptySet(),
    val dnsRewrites: List<DnsRewriteRule> = emptyList(),
    val excludedPackages: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val userWhitelist: List<DomainRule> = emptyList(),
    val userBlacklist: List<DomainRule> = emptyList(),
    val sources: List<BlocklistSource> = DefaultSources.createDefaultList(),
    val showHomeBlockRate: Boolean = true,
    val showHomeChart24h: Boolean = true,
    val showHomeActiveDns: Boolean = true,
    val showHomeTopInsights: Boolean = true,
    val showHomeRecentBlocked: Boolean = true,
    val updateRepo: String = "AndrejXX/AdBlocker",
    val lastGlobalSyncMs: Long = 0L,
    val compiledRuleCount: Int = 0
)

data class DnsLogEntry(
    val id: Long,
    val timestampMs: Long,
    val domain: String,
    val queryType: String,
    val action: DnsAction,
    val reason: DnsReason,
    val latencyMs: Long,
    val appPackage: String = "",
    val appLabel: String = ""
)

data class TopCounterItem(
    val key: String,
    val label: String,
    val count: Long
)

data class DailyTrendPoint(
    val dayLabel: String,
    val blocked: Long,
    val allowed: Long
)

data class RetryStormAlert(
    val appPackage: String,
    val appLabel: String,
    val countPerMinute: Int
)

data class StatsSnapshot(
    val blockedToday: Long = 0L,
    val totalQueriesToday: Long = 0L,
    val blockedWeek: Long = 0L,
    val totalQueriesWeek: Long = 0L,
    val cacheHitsToday: Long = 0L,
    val cacheLookupsToday: Long = 0L,
    val lastLatencyMs: Long = 0L,
    val hourlyBlocked: List<Long> = List(24) { 0L },
    val hourlyAllowed: List<Long> = List(24) { 0L },
    val dailyTrend7d: List<DailyTrendPoint> = emptyList(),
    val topBlockedDomains: List<TopCounterItem> = emptyList(),
    val topTrackerApps: List<TopCounterItem> = emptyList(),
    val retryStormAlert: RetryStormAlert? = null
) {
    val blockRatePercent: Double
        get() = if (totalQueriesToday == 0L) 0.0 else (blockedToday * 100.0) / totalQueriesToday

    val cacheHitPercent: Double
        get() = if (cacheLookupsToday == 0L) 0.0 else (cacheHitsToday * 100.0) / cacheLookupsToday

    val estimatedDataSavedTodayBytes: Long
        get() = blockedToday * 48L * 1024L

    val estimatedDataSavedWeekBytes: Long
        get() = blockedWeek * 48L * 1024L
}

data class SyncUiState(
    val isSyncing: Boolean = false,
    val progressText: String = "",
    val lastResultMessage: String = "",
    val lastError: String? = null
)

data class SourceHealthResult(
    val sourceName: String,
    val url: String,
    val ok: Boolean,
    val statusCode: Int,
    val latencyMs: Long,
    val detail: String
)
