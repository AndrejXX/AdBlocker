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

enum class SourceCategory(val badge: String) {
    ADS("ADS"),
    SECURITY("SECURITY"),
    TELEMETRY("TELEMETRY"),
    SPECIALTY("SPECIALTY"),
    CUSTOM("CUSTOM")
}

enum class AppDnsPolicy {
    FILTER,
    LIGHT,
    BYPASS,
    BLOCK_ALL
}

enum class DgaSensitivity {
    OFF,
    LOW,
    MEDIUM,
    HIGH
}

enum class RuleMatchType {
    EXACT,
    SUBDOMAIN,
    WILDCARD,
    REGEX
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
    TLD_BLOCK,
    PUNYCODE_BLOCK,
    REBIND_BLOCK,
    DGA_HEURISTIC,
    AAAA_BLOCK,
    PRIVACY_PACK,
    SPLIT_HORIZON,
    SAFESEARCH,
    CNAME_CLOAK,
    DNS_REWRITE,
    LIGHT_BLOCKLIST,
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
            id = "cloudflare_malware_doh",
            name = "Cloudflare Malware Block DoH (1.1.1.2)",
            shortName = "Cloudflare Security",
            protocol = DnsProtocol.DOH,
            endpoint = "https://security.cloudflare-dns.com/dns-query"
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
    val category: SourceCategory = if (isBuiltIn) SourceCategory.ADS else SourceCategory.CUSTOM,
    val description: String = "",
    val etag: String? = null,
    val lastModified: String? = null,
    val lastSyncMs: Long = 0L,
    val domainCount: Int = 0,
    val uniqueAddedCount: Int = 0,
    val duplicateCount: Int = 0,
    val lastError: String? = null
)

object DefaultSources {
    // Ads & Trackers
    const val ID_HAGEZI_LIGHT = "hagezi_light"
    const val ID_HAGEZI_MULTI = "hagezi_multi"
    const val ID_HAGEZI_PRO = "hagezi_pro"
    const val ID_HAGEZI_PRO_PLUS = "hagezi_pro_plus"
    const val ID_HAGEZI_ULTIMATE = "hagezi_ultimate"
    const val ID_OISD_SMALL = "oisd_small"
    const val ID_OISD_BIG = "oisd_big"
    const val ID_ADGUARD_DNS = "adguard_dns"
    const val ID_1HOSTS_LITE = "onehosts_lite"
    const val ID_1HOSTS_XTRA = "onehosts_xtra"
    const val ID_STEVENBLACK = "stevenblack"
    const val ID_PETER_LOWE = "peter_lowe"
    const val ID_ADAWAY = "adaway_default"
    const val ID_DAN_POLLOCK = "dan_pollock"
    const val ID_HAGEZI_POPUP = "hagezi_popup"

    // Security & Anti-Malware
    const val ID_HAGEZI_TIF_MEDIUM = "hagezi_tif_medium"
    const val ID_HAGEZI_TIF_FULL = "hagezi_tif_full"
    const val ID_HAGEZI_FAKE = "hagezi_fake"
    const val ID_URLHAUS = "urlhaus_malware"
    const val ID_PHISHING_ARMY = "phishing_army"
    const val ID_DANDELION_MALWARE = "dandelion_malware"
    const val ID_SCAM_BLOCKLIST = "scam_durablenapkin"
    const val ID_HAGEZI_NRD = "hagezi_nrd_30d"

    // OEM & OS Telemetry
    const val ID_NATIVE_XIAOMI = "hagezi_native_xiaomi"
    const val ID_NATIVE_SAMSUNG = "hagezi_native_samsung"
    const val ID_NATIVE_WINOFFICE = "hagezi_native_winoffice"
    const val ID_NATIVE_APPLE = "hagezi_native_apple"

    // Specialty
    const val ID_HAGEZI_GAMBLING = "hagezi_gambling"
    const val ID_OISD_NSFW_SMALL = "oisd_nsfw_small"
    const val ID_HAGEZI_DOH_BYPASS = "hagezi_doh_bypass"

    val LIGHT_IDS = setOf(ID_STEVENBLACK, ID_PETER_LOWE)
    val BALANCED_IDS = setOf(ID_HAGEZI_MULTI, ID_HAGEZI_TIF_MEDIUM, ID_NATIVE_XIAOMI)
    val STRICT_IDS = setOf(ID_HAGEZI_PRO, ID_HAGEZI_TIF_MEDIUM, ID_OISD_BIG, ID_ADGUARD_DNS)

    fun createDefaultList(): List<BlocklistSource> = listOf(
        // --- ADS & TRACKERS ---
        BlocklistSource(
            id = ID_HAGEZI_LIGHT,
            name = "HaGeZi Multi Light",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Basic ads & trackers with almost zero false positives"
        ),
        BlocklistSource(
            id = ID_HAGEZI_MULTI,
            name = "HaGeZi Multi Normal",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
            enabled = true,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "All-round ads, trackers & telemetry (Balanced default)"
        ),
        BlocklistSource(
            id = ID_HAGEZI_PRO,
            name = "HaGeZi Multi Pro",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Extended ad, tracker & telemetry sweep (recommended daily)"
        ),
        BlocklistSource(
            id = ID_HAGEZI_PRO_PLUS,
            name = "HaGeZi Multi Pro++",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Aggressive blocking; rare whitelisting may be needed"
        ),
        BlocklistSource(
            id = ID_HAGEZI_ULTIMATE,
            name = "HaGeZi Multi Ultimate",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Maximum blocking for power users; expects occasional whitelisting"
        ),
        BlocklistSource(
            id = ID_OISD_SMALL,
            name = "OISD Small",
            url = "https://small.oisd.nl/",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Lightweight, strictly maintained zero-breakage ad list"
        ),
        BlocklistSource(
            id = ID_OISD_BIG,
            name = "OISD Big",
            url = "https://big.oisd.nl/",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Comprehensive catch-all prioritizing zero app breakage"
        ),
        BlocklistSource(
            id = ID_ADGUARD_DNS,
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Official AdGuard mobile & web DNS adblock filter"
        ),
        BlocklistSource(
            id = ID_1HOSTS_LITE,
            name = "1Hosts (Lite)",
            url = "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/adblock.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Compact, balanced set-and-forget ad & tracker filter"
        ),
        BlocklistSource(
            id = ID_1HOSTS_XTRA,
            name = "1Hosts (Xtra)",
            url = "https://raw.githubusercontent.com/badmojr/1Hosts/master/Xtra/adblock.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Aggressive privacy & ad blocking against emerging trackers"
        ),
        BlocklistSource(
            id = ID_STEVENBLACK,
            name = "StevenBlack Unified Hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Classic unified adware & malware hosts compilation"
        ),
        BlocklistSource(
            id = ID_PETER_LOWE,
            name = "Peter Lowe Adservers",
            url = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Ultra-compact, long-trusted ad & tracking server list"
        ),
        BlocklistSource(
            id = ID_ADAWAY,
            name = "AdAway Default Blocklist",
            url = "https://adaway.org/hosts.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Lightweight Android mobile ad hosts maintained by AdAway"
        ),
        BlocklistSource(
            id = ID_DAN_POLLOCK,
            name = "Dan Pollock's Hosts",
            url = "https://someonewhocares.org/hosts/zero/hosts",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Established hosts blocking shock sites, ads & trackers"
        ),
        BlocklistSource(
            id = ID_HAGEZI_POPUP,
            name = "HaGeZi Pop-Up Ads",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.ADS,
            description = "Targets intrusive and malicious pop-up ad networks"
        ),

        // --- SECURITY & ANTI-MALWARE ---
        BlocklistSource(
            id = ID_HAGEZI_TIF_MEDIUM,
            name = "HaGeZi Threat Intelligence (Medium)",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt",
            enabled = true,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Mobile-sized malware, phishing, scam & C2 feed (recommended add-on)"
        ),
        BlocklistSource(
            id = ID_HAGEZI_TIF_FULL,
            name = "HaGeZi Threat Intelligence Feeds (Full)",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Full malware, phishing, C2, ransomware & cryptojacking threat feed"
        ),
        BlocklistSource(
            id = ID_HAGEZI_FAKE,
            name = "HaGeZi Fake & Scams",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/fake.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Blocks fake shops, rip-offs, traps & counterfeit sites"
        ),
        BlocklistSource(
            id = ID_URLHAUS,
            name = "URLhaus Malware (abuse.ch)",
            url = "https://urlhaus.abuse.ch/downloads/hostfile/",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Live domains actively distributing malware payloads"
        ),
        BlocklistSource(
            id = ID_PHISHING_ARMY,
            name = "Phishing Army Extended",
            url = "https://phishing.army/download/phishing_army_blocklist_extended.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Dedicated active phishing & credential-theft blocklist"
        ),
        BlocklistSource(
            id = ID_DANDELION_MALWARE,
            name = "Dandelion Sprout Anti-Malware",
            url = "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareAdGuardHome.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Curated anti-malware & scam DNS filter (AdGuard edition)"
        ),
        BlocklistSource(
            id = ID_SCAM_BLOCKLIST,
            name = "Scam Blocklist (DurableNapkin)",
            url = "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/adguard.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Community-verified online scam & fraud domains"
        ),
        BlocklistSource(
            id = ID_HAGEZI_NRD,
            name = "Newly Registered Domains (NRD)",
            url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/dyndns.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SECURITY,
            description = "Dynamic DNS & newly abused domains heavily used in phishing and fresh malware campaigns"
        ),

        // --- OEM & OS TELEMETRY ---
        BlocklistSource(
            id = ID_NATIVE_XIAOMI,
            name = "HaGeZi Native: Xiaomi",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt",
            enabled = true,
            isBuiltIn = true,
            category = SourceCategory.TELEMETRY,
            description = "Extensive MIUI / HyperOS native telemetry & ad trackers"
        ),
        BlocklistSource(
            id = ID_NATIVE_SAMSUNG,
            name = "HaGeZi Native: Samsung",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.TELEMETRY,
            description = "Samsung phone, tablet & Smart TV native trackers"
        ),
        BlocklistSource(
            id = ID_NATIVE_WINOFFICE,
            name = "HaGeZi Native: Windows & Office",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.TELEMETRY,
            description = "Microsoft Windows & Office telemetry endpoints"
        ),
        BlocklistSource(
            id = ID_NATIVE_APPLE,
            name = "HaGeZi Native: Apple",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.TELEMETRY,
            description = "Apple diagnostics, metrics & ad attribution trackers"
        ),

        // --- SPECIALTY ---
        BlocklistSource(
            id = ID_HAGEZI_GAMBLING,
            name = "HaGeZi Gambling",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SPECIALTY,
            description = "Comprehensive online betting, casino & gambling filter"
        ),
        BlocklistSource(
            id = ID_OISD_NSFW_SMALL,
            name = "OISD NSFW Small",
            url = "https://nsfw-small.oisd.nl/",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SPECIALTY,
            description = "Lightweight adult & shock content filter (top 1M sites)"
        ),
        BlocklistSource(
            id = ID_HAGEZI_DOH_BYPASS,
            name = "HaGeZi DoH / VPN / Proxy Bypass",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt",
            enabled = false,
            isBuiltIn = true,
            category = SourceCategory.SPECIALTY,
            description = "Comprehensive blocker for encrypted DNS & proxy bypasses"
        )
    )
}

data class DomainRule(
    val domain: String,
    val includeSubdomains: Boolean = true,
    val matchType: RuleMatchType = if (includeSubdomains) RuleMatchType.SUBDOMAIN else RuleMatchType.EXACT,
    val addedAtMs: Long = System.currentTimeMillis(),
    val note: String = "",
    val expiresAtMs: Long = 0L
) {
    fun isExpired(nowMs: Long = System.currentTimeMillis()): Boolean {
        return expiresAtMs > 0L && nowMs >= expiresAtMs
    }
}

data class SavedConfigProfile(
    val id: String,
    val name: String,
    val filterProfile: FilterProfile = FilterProfile.BALANCED,
    val upstreamId: String = "cloudflare_doh",
    val fallbackUpstreamId: String = "cloudflare_udp",
    val blockedTlds: Set<String> = emptySet(),
    val privacyPackIds: Set<String> = emptySet(),
    val blockPunycodeEnabled: Boolean = true,
    val dnsRebindingProtection: Boolean = true,
    val dgaSensitivity: DgaSensitivity = DgaSensitivity.OFF,
    val blockAaaaEnabled: Boolean = false,
    val safeSearchEnabled: Boolean = false,
    val youtubeRestrictedEnabled: Boolean = false
)

data class DnsRewriteRule(
    val domain: String,
    val targetIp: String,
    val addedAtMs: Long = System.currentTimeMillis()
)

data class AppConfig(
    val profile: FilterProfile = FilterProfile.BALANCED,
    val themeId: String = "bento_modern_dark",
    val powerButtonStyleId: String = "titan_core",
    val powerButtonSpeed: String = "normal",
    val powerButtonIcon: String = "shield",
    val blockedTlds: Set<String> = emptySet(),
    val networkProfileAutoEnabled: Boolean = false,
    val wifiProfile: FilterProfile = FilterProfile.BALANCED,
    val mobileProfile: FilterProfile = FilterProfile.STRICT,
    val autoBackupEnabled: Boolean = false,
    val autoBackupUri: String = "",
    val lastAutoBackupMs: Long = 0L,
    val unprotectedAutoProtectMin: Int = 0,
    val blockPunycodeEnabled: Boolean = true,
    val blockNrdEnabled: Boolean = false,
    val dnsRebindingProtection: Boolean = true,
    val dgaSensitivity: DgaSensitivity = DgaSensitivity.OFF,
    val blockAaaaEnabled: Boolean = false,
    val appCustomDnsMap: Map<String, String> = emptyMap(),
    val splitHorizonEnabled: Boolean = false,
    val splitHorizonDomains: Set<String> = setOf("local", "lan", "home"),
    val splitHorizonDnsIp: String = "",
    val privacyPackIds: Set<String> = emptySet(),
    val notifyNewAppsEnabled: Boolean = true,
    val watchlistDomains: Set<String> = emptySet(),
    val watchlistApps: Set<String> = emptySet(),
    val watchlistNotifyEnabled: Boolean = true,
    val logCapacity: Int = 500,
    val savedProfiles: List<SavedConfigProfile> = emptyList(),
    val activeNamedProfileId: String = "",
    val appLanguage: String = "en",
    val autoDayNightThemeEnabled: Boolean = false,
    val dayThemeId: String = "bento_modern_light",
    val nightThemeId: String = "bento_modern_dark",
    val retryStormAutoThrottleEnabled: Boolean = true,
    val scheduleAppPackages: Set<String> = emptySet(),
    val settingsSectionOrder: List<String> = emptyList(),
    val hiddenSettingsSections: Set<String> = emptySet(),
    val collapsedSettingsSections: Set<String> = setOf("always_on", "oem_guide", "dns", "diagnostics", "backup", "updates"),
    val uiSchemaVersion: Int = 4,
    val hiddenSettingsRows: Set<String> = emptySet(),
    val settingsRowOrder: Map<String, List<String>> = emptyMap(),
    val alwaysOnEnabled: Boolean = true,
    val userDesiredActive: Boolean = false,
    val showNotificationStatus: Boolean = true,
    val sessionStartedAtMs: Long = 0L,
    val autoRecoveryCount: Int = 0,
    val lastRecoveryMs: Long = 0L,
    val upstreamId: String = "cloudflare_doh",
    val fallbackUpstreamId: String = "cloudflare_udp",
    val customDnsProfiles: List<CustomDnsProfile> = emptyList(),
    val blockMode: BlockMode = BlockMode.ZERO_IP,
    val swrCacheEnabled: Boolean = true,
    val blockHttpsSvcb: Boolean = false,
    val cnameCloakingEnabled: Boolean = true,
    val antiDohBypassEnabled: Boolean = true,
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
    val autoSyncListsEnabled: Boolean = true,
    val autoUpdateAppEnabled: Boolean = true,
    val autoPauseCaptivePortal: Boolean = true,
    val trustedWifiEnabled: Boolean = false,
    val trustedWifiSsids: Set<String> = emptySet(),
    val quickBlockIds: Set<String> = emptySet(),
    val dnsRewrites: List<DnsRewriteRule> = emptyList(),
    val excludedPackages: Set<String> = emptySet(),
    val lightPackages: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val userWhitelist: List<DomainRule> = emptyList(),
    val userBlacklist: List<DomainRule> = emptyList(),
    val sources: List<BlocklistSource> = DefaultSources.createDefaultList(),
    val showHomeBlockRate: Boolean = true,
    val showHomeChart24h: Boolean = true,
    val showHomeActiveDns: Boolean = true,
    val showHomeTopInsights: Boolean = true,
    val showHomeRecentBlocked: Boolean = true,
    val batteryBannerDismissed: Boolean = false,
    val updateRepo: String = "AndrejXX/AdBlocker",
    val lastGlobalSyncMs: Long = 0L,
    val compiledRuleCount: Int = 0,
    val lightCompiledRuleCount: Int = 0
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
    val appLabel: String = "",
    val isFirstSeen: Boolean = false,
    val isFirstIn30d: Boolean = false,
    val isScreenOff: Boolean = false,
    val isWatchlisted: Boolean = false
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
    val blockedMonth: Long = 0L,
    val totalQueriesMonth: Long = 0L,
    val prevWeekBlocked: Long = 0L,
    val prevWeekTotal: Long = 0L,
    val screenOffBlockedToday: Long = 0L,
    val newDomainsToday: Int = 0,
    val cacheHitsToday: Long = 0L,
    val cacheLookupsToday: Long = 0L,
    val lastLatencyMs: Long = 0L,
    val latencyHistory: List<Long> = emptyList(),
    val hourlyBlocked: List<Long> = List(24) { 0L },
    val hourlyAllowed: List<Long> = List(24) { 0L },
    val dailyTrend7d: List<DailyTrendPoint> = emptyList(),
    val dailyTrend30d: List<DailyTrendPoint> = emptyList(),
    val topBlockedDomains: List<TopCounterItem> = emptyList(),
    val topTrackerApps: List<TopCounterItem> = emptyList(),
    val topScreenOffApps: List<TopCounterItem> = emptyList(),
    val safeModePassedDomains: List<String> = emptyList(),
    val recentUrls: List<RecentUrlEntry> = emptyList(),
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

    val estimatedDataSavedMonthBytes: Long
        get() = blockedMonth * 48L * 1024L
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


enum class NetworkTransportType {
    UNKNOWN,
    WIFI,
    CELLULAR
}

data class TldPreset(
    val tld: String,
    val category: String,
    val description: String
)

object TldCatalog {
    val PRESETS: List<TldPreset> = listOf(
        TldPreset("top", "HIGH RISK", "Frequently abused for phishing, scam & tracker domains"),
        TldPreset("xyz", "SPAM / ADS", "Common disposable ad & malware infrastructure TLD"),
        TldPreset("click", "AD TRACKING", "Click-tracking redirects and ad-tech beacons"),
        TldPreset("zip", "SECURITY", "High phishing risk (confusable with .zip archives)"),
        TldPreset("mov", "SECURITY", "High phishing risk (confusable with .mov videos)"),
        TldPreset("tk", "ABUSE", "Legacy free TLD heavily associated with spam"),
        TldPreset("ml", "ABUSE", "Legacy free TLD frequently used by ad/spam networks"),
        TldPreset("ga", "ABUSE", "Legacy free TLD with high malicious domain ratio"),
        TldPreset("cf", "ABUSE", "Legacy free TLD with high malicious domain ratio"),
        TldPreset("gq", "ABUSE", "Legacy free TLD commonly used for phishing"),
        TldPreset("buzz", "SPAM / ADS", "Low-cost bulk promotional and ad domains"),
        TldPreset("icu", "SPAM / ADS", "Commonly used for pop-up and tracker domains"),
        TldPreset("work", "SPAM / ADS", "Frequently used in bulk spam campaigns"),
        TldPreset("loan", "PHISHING", "High-risk financial spam and scam TLD"),
        TldPreset("cam", "AD TRACKING", "Adult ad redirects and malicious pop-unders"),
        TldPreset("shop", "PROMO", "Frequent aggressive e-commerce ad trackers")
    )
}


data class PrivacyPack(
    val id: String,
    val name: String,
    val badge: String,
    val description: String,
    val domains: Set<String>
)

object PrivacyPacksCatalog {
    val ALL: List<PrivacyPack> = listOf(
        PrivacyPack(
            id = "oem_telemetry",
            name = "OEM Telemetry Shield",
            badge = "TELEMETRY",
            description = "Blocks Xiaomi, Samsung, Huawei, OnePlus & Oppo background tracking beacons",
            domains = setOf(
                "tracking.miui.com", "tracking.intl.miui.com", "data.mistat.xiaomi.com",
                "data.mistat.intl.xiaomi.com", "sdkconfig.ad.xiaomi.com", "sdkconfig.ad.intl.xiaomi.com",
                "api.ad.xiaomi.com", "globalapi.ad.xiaomi.com", "logupdate.avlyun.sec.miui.com",
                "samsungads.com", "smetrics.samsung.com", "nmetrics.samsung.com", "samsungcloudsolution.com",
                "metrics.data.hicloud.com", "logservice.hicloud.com", "logbak.hicloud.com",
                "open.oneplus.net", "analytics.oneplus.cn", "adx.ads.oppomobile.com", "data.ads.oppomobile.com"
            )
        ),
        PrivacyPack(
            id = "smart_tv_iot",
            name = "Smart TV & IoT Trackers",
            badge = "IOT / TV",
            description = "Blocks LG, Samsung TV, Roku, FireTV, Sony & Tuya ACR telemetry endpoints",
            domains = setOf(
                "lgsmartad.com", "smartclip.net", "ngfts.lge.com", "yumenetworks.com",
                "acr0.samsungcloudsolution.com", "lcprd1.samsungcloudsolution.net",
                "scribe.logs.roku.com", "cooper.logs.roku.com", "display.ravm.tv",
                "device-metrics-us.amazon.com", "device-metrics-us-2.amazon.com",
                "fls-na.amazon.com", "mads.amazon.com", "tuyaeu.com", "tuyaus.com"
            )
        ),
        PrivacyPack(
            id = "crypto_miners",
            name = "Crypto Miners & Cryptojacking",
            badge = "SECURITY",
            description = "Blocks in-browser cryptojacking scripts and unauthorized mining pools",
            domains = setOf(
                "coinhive.com", "coin-hive.com", "authedmine.com", "cryptoloot.pro",
                "crypto-loot.com", "jsecoin.com", "minero.cc", "webminepool.com",
                "monerominer.rocks", "ppoi.org", "miner.pr0gramm.com", "webminerpool.com",
                "statdynamic.com", "afminer.com", "coinimp.com", "hostingcloud.racing"
            )
        ),
        PrivacyPack(
            id = "gambling_pack",
            name = "Gambling & Betting Shield",
            badge = "FOCUS",
            description = "Blocks major online casinos, sportsbooks, and gambling ad networks",
            domains = setOf(
                "bet365.com", "betway.com", "bwin.com", "888casino.com", "888sport.com",
                "pokerstars.com", "unibet.com", "williamhill.com", "ladbrokes.com",
                "paddypower.com", "betfair.com", "1xbet.com", "stake.com", "roobet.com",
                "supersport.hr", "psk.hr", "germaniasport.hr", "favbet.hr", "admiral.hr"
            )
        )
    )

    fun byId(id: String): PrivacyPack? = ALL.firstOrNull { it.id == id }
}

data class RecentUrlEntry(
    val domain: String,
    val lastSeenMs: Long,
    val hitCount: Int,
    val lastAction: DnsAction,
    val lastReason: DnsReason,
    val lastQueryType: String,
    val lastLatencyMs: Long,
    val appLabel: String,
    val appPackage: String,
    val isFirstSeen: Boolean,
    val isFirstIn30d: Boolean,
    val isScreenOff: Boolean,
    val isWatchlisted: Boolean
)

data class AppInspectorStats(
    val packageName: String,
    val appLabel: String,
    val blockedCount: Long,
    val allowedCount: Long,
    val screenOffBlockedCount: Long,
    val topBlockedDomains: List<Pair<String, Int>>
)
