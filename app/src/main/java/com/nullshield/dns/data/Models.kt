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

enum class RoutingMode {
    LOCAL_VPN,
    SHIZUKU_PRIVATE_DNS
}

/**
 * Exact 7 BlockAds accent color presets.
 */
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
    USER_WHITELIST,
    USER_BLACKLIST,
    BLOCKLIST,
    LIST_EXCEPTION,
    CACHE,
    DEFAULT,
    PAUSED,
    CAPTIVE_PORTAL,
    UPSTREAM_ERROR
}

enum class VpnStatus {
    INACTIVE,
    ACTIVE,
    PAUSED
}

data class ShizukuDotPreset(
    val name: String,
    val host: String
)

object ShizukuDotPresets {
    val ALL: List<ShizukuDotPreset> = listOf(
        ShizukuDotPreset("AdGuard DNS (Default)", "dns.adguard-dns.com"),
        ShizukuDotPreset("Mullvad Base (Ads + Trackers)", "base.dns.mullvad.net"),
        ShizukuDotPreset("ControlD (Ads & Trackers)", "p2.freedns.controld.com"),
        ShizukuDotPreset("Quad9 (Malware Blocking)", "dns.quad9.net"),
        ShizukuDotPreset("Cloudflare Security", "security.cloudflare-dns.com")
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
    const val CUSTOM_ID = "custom"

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

    fun resolve(config: AppConfig): UpstreamPreset {
        if (config.upstreamId == CUSTOM_ID) {
            val proto = config.customUpstreamProtocol
            return UpstreamPreset(
                id = CUSTOM_ID,
                name = "Custom ${proto.name} (${config.customUpstreamEndpoint})",
                shortName = "Custom ${proto.name}",
                protocol = proto,
                endpoint = config.customUpstreamEndpoint.ifBlank { "https://cloudflare-dns.com/dns-query" },
                tlsHost = config.customUpstreamHost,
                port = config.customUpstreamPort
            )
        }
        return ALL.firstOrNull { it.id == config.upstreamId } ?: ALL.first()
    }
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
    val addedAtMs: Long = System.currentTimeMillis()
)

data class AppConfig(
    val profile: FilterProfile = FilterProfile.BALANCED,
    val accentColor: AccentColor = AccentColor.GREEN,
    val routingMode: RoutingMode = RoutingMode.LOCAL_VPN,
    val shizukuAutoPrivateDns: Boolean = true,
    val shizukuDotHost: String = "dns.adguard-dns.com",
    val savedPrivateDnsMode: String = "",
    val savedPrivateDnsSpecifier: String = "",
    val upstreamId: String = "cloudflare_doh",
    val customUpstreamProtocol: DnsProtocol = DnsProtocol.DOH,
    val customUpstreamEndpoint: String = "https://cloudflare-dns.com/dns-query",
    val customUpstreamHost: String = "",
    val customUpstreamPort: Int = 853,
    val blockMode: BlockMode = BlockMode.ZERO_IP,
    val ipv6Enabled: Boolean = true,
    val autoStartOnBoot: Boolean = true,
    val syncWifiOnly: Boolean = true,
    val autoPauseCaptivePortal: Boolean = true,
    val excludedPackages: Set<String> = emptySet(),
    val userWhitelist: List<DomainRule> = emptyList(),
    val userBlacklist: List<DomainRule> = emptyList(),
    val sources: List<BlocklistSource> = DefaultSources.createDefaultList(),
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
    val latencyMs: Long
)

data class StatsSnapshot(
    val blockedToday: Long = 0L,
    val totalQueriesToday: Long = 0L,
    val cacheHitsToday: Long = 0L,
    val cacheLookupsToday: Long = 0L,
    val lastLatencyMs: Long = 0L
) {
    val blockRatePercent: Double
        get() = if (totalQueriesToday == 0L) 0.0 else (blockedToday * 100.0) / totalQueriesToday

    val cacheHitPercent: Double
        get() = if (cacheLookupsToday == 0L) 0.0 else (cacheHitsToday * 100.0) / cacheLookupsToday
}

data class SyncUiState(
    val isSyncing: Boolean = false,
    val progressText: String = "",
    val lastResultMessage: String = "",
    val lastError: String? = null
)
