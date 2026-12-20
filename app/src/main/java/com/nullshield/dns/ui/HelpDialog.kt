package com.nullshield.dns.ui

import android.content.Context
import com.google.android.material.dialog.MaterialAlertDialogBuilder

object HelpDialog {

    fun show(context: Context, title: String, message: String) {
        MaterialAlertDialogBuilder(context)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("Got it", null)
            .show()
    }

    const val ACCENT_COLOR_TITLE = "Accent Color"
    const val ACCENT_COLOR_MSG =
        "Changes the primary highlight color across the entire app, including the Power button glow, active Floating Capsule tab indicator, Block Rate progress bar, and the Home Screen widget."

    const val HOME_CARDS_TITLE = "Customize Home Cards"
    const val HOME_CARDS_MSG =
        "Choose which telemetry and shortcut cards appear on the Home screen. Hide cards you don't need (such as the 24h/7d chart, Top Insights, or Recent Blocked) for a cleaner, shorter dashboard without affecting background protection."

    const val PRIMARY_DNS_TITLE = "Primary Upstream DNS"
    const val PRIMARY_DNS_MSG =
        "The DNS resolver NullShield forwards allowed (non-blocked) queries to.\n\n" +
        "• DoH (DNS-over-HTTPS) & DoT (DNS-over-TLS): Encrypts your DNS queries so your ISP or public Wi-Fi cannot see or tamper with them.\n" +
        "• UDP/53: Unencrypted, slightly lower latency on trusted networks.\n" +
        "• Custom Profiles: Save multiple personal endpoints (e.g., NextDNS, ControlD, or a local Pi-hole/AdGuard Home) and switch with one tap."

    const val FALLBACK_DNS_TITLE = "Fallback DNS Resolver"
    const val FALLBACK_DNS_MSG =
        "A backup resolver used automatically if your Primary Upstream DNS times out or fails (for example, during Wi-Fi to 4G/5G handoffs or temporary outages). Setting a fast UDP resolver like Cloudflare 1.1.1.1 prevents brief 'No Internet' hiccups."

    const val BLOCK_MODE_TITLE = "Blocked Response Mode"
    const val BLOCK_MODE_MSG =
        "Controls what DNS answer NullShield returns when a domain is blocked:\n\n" +
        "• 0.0.0.0 / :: (Zero IP — Recommended): Instantly returns an unspecified IP address. Most apps drop the ad connection immediately without retrying.\n" +
        "• NXDOMAIN: Tells the app the domain does not exist (with a synthetic SOA record for negative caching). Useful if a specific app handles NXDOMAIN cleaner than 0.0.0.0."

    const val SWR_CACHE_TITLE = "Stale-While-Revalidate Cache"
    const val SWR_CACHE_MSG =
        "Speeds up page and app loading to ~0 ms for frequently visited domains.\n\n" +
        "When a cached DNS record's TTL expires, NullShield immediately serves the recent cached IP so your app doesn't wait on the network, while silently fetching a fresh IP in the background for the next request. Safe for everyday browsing; disable only if you frequently switch dynamic LAN IPs."

    const val HTTPS_SVCB_TITLE = "Block HTTPS / SVCB Queries"
    const val HTTPS_SVCB_MSG =
        "Returns an immediate empty (NODATA) answer for DNS Type 65 (HTTPS) and Type 64 (SVCB) queries.\n\n" +
        "Modern browsers and ad SDKs use HTTPS/SVCB records to discover alternative HTTP/3 (QUIC) endpoints or Encrypted Client Hello parameters that can bypass certain filters. Blocking these forces standard A/AAAA resolution without breaking websites."

    const val CNAME_CLOAKING_TITLE = "CNAME Cloaking Protection"
    const val CNAME_CLOAKING_MSG =
        "Stops first-party disguised trackers.\n\n" +
        "Some websites hide third-party trackers behind their own subdomain (e.g., metrics.news-site.com -> tracker.adtech.com via a DNS CNAME record). NullShield inspects upstream CNAME chains and blocks the query if any target matches your blocklists or Blacklist."

    const val ANTI_DOH_TITLE = "Anti-DoH Bypass Protection"
    const val ANTI_DOH_MSG =
        "Prevents browsers and apps from bypassing NullShield with their own built-in DNS-over-HTTPS.\n\n" +
        "Blocks well-known DoH bootstrap and canary domains (such as use-application-dns.net, dns.google, mask.icloud.com, and cloudflare-dns.com) inside the VPN tunnel so apps fall back to NullShield. NullShield's own configured upstream DoH is excluded from the tunnel and continues working normally."

    const val IPV6_TITLE = "IPv6 DNS Filtering"
    const val IPV6_MSG =
        "Adds a virtual IPv6 DNS route inside the local VPN tunnel so AAAA (IPv6) queries are filtered alongside IPv4 queries. Prevents IPv6 DNS leaks on dual-stack mobile and Wi-Fi networks."

    const val AUTO_BOOT_TITLE = "Auto-start on Device Boot"
    const val AUTO_BOOT_MSG =
        "Automatically starts the NullShield DNS VPN tunnel right after your phone restarts or after the app updates, provided Android VPN permission has already been granted."

    const val CAPTIVE_PORTAL_TITLE = "Auto-bypass on Captive Portal"
    const val CAPTIVE_PORTAL_MSG =
        "Automatically switches NullShield to pass-through mode whenever Android detects a public Wi-Fi login screen (hotel, airport, cafe). Once you sign in and internet access is validated, filtering resumes automatically."

    const val TRUSTED_WIFI_TITLE = "Trusted Wi-Fi (Auto-pause)"
    const val TRUSTED_WIFI_MSG =
        "Automatically pauses filtering when connected to specific Wi-Fi network names (SSIDs) — ideal if your home or office network already runs Pi-hole or AdGuard Home. Filtering automatically resumes as soon as you switch to mobile data or another Wi-Fi."

    const val BATTERY_OPT_TITLE = "Battery Optimization"
    const val BATTERY_OPT_MSG =
        "Android's aggressive Doze and OEM battery killers (especially on Xiaomi/HyperOS and Samsung) can freeze background VPN services. Setting NullShield to 'Unrestricted' keeps DNS resolution instant and reliable with negligible battery impact."

    const val STATUS_NOTIF_TITLE = "Status Notification"
    const val STATUS_NOTIF_MSG =
        "NullShield uses a silent minimal notification channel so no shield icon appears in your status bar. Tap this row to open Android's notification settings for NullShield and toggle 'Show notifications' OFF if you want to hide the notification card completely — the VPN tunnel continues working normally."

    const val APP_CONTROL_TITLE = "Per-App Control (Bypass / Kill-Switch)"
    const val APP_CONTROL_MSG =
        "Controls how NullShield treats individual apps (tap any app to cycle modes):\n\n" +
        "• FILTER (default): Normal ad & tracker blocking.\n" +
        "• BYPASS: Excludes the app completely from the VPN tunnel (useful for banking, casting, or local LAN apps).\n" +
        "• BLOCK ALL (Android 10+): DNS Kill-Switch that blocks all DNS lookups for that app — ideal for offline games or noisy apps you don't want accessing the internet."

    const val APP_LOCK_TITLE = "Biometric / PIN App Lock"
    const val APP_LOCK_MSG =
        "Requires your phone's fingerprint, face unlock, PIN, or pattern before opening NullShield when returning from the background. Prevents accidental disabling of protection or tampering with filters and rules."

    const val SELF_TEST_TITLE = "Shield & DNS Self-Test"
    const val SELF_TEST_MSG =
        "Runs an instant diagnostic check verifying your VPN tunnel status, Android Private DNS conflict check, IPv6/CNAME/Anti-DoH/SWR configuration, blocklist match on ad.doubleclick.net, and live response latency (ms) of both your Primary and Fallback DNS resolvers."

    const val RULE_TESTER_TITLE = "Domain / Rule Tester"
    const val RULE_TESTER_MSG =
        "Enter any domain name to immediately see whether NullShield blocks, allows, or rewrites it, which exact rule matched (Temporary Allow, Whitelist, Blacklist, Wildcard/Regex, Quick Block, Focus Schedule, or External List), and how many microseconds the lookup took."

    const val CLEAR_CACHE_TITLE = "Clear DNS Cache"
    const val CLEAR_CACHE_MSG =
        "Immediately empties NullShield's in-memory LRU DNS cache (including stale SWR entries). Use this if a website recently changed servers or if you want fresh upstream lookups right away."

    const val RESET_STATS_TITLE = "Reset Statistics"
    const val RESET_STATS_MSG =
        "Resets today's counters, 7-day history, 24-hour activity chart, estimated data saved, and Top Domains / Top Apps rankings back to zero. Your blocklists, Whitelist/Blacklist, and settings are not affected."

    const val CHECK_UPDATES_TITLE = "Check for Updates (GitHub)"
    const val CHECK_UPDATES_MSG =
        "Queries the latest GitHub Release in your configured repository and lets you download and install newer signed APK builds directly inside NullShield. Long-press this row to change the owner/repo slug."

    const val AUTOMATION_TITLE = "Tasker / MacroDroid Intents"
    const val AUTOMATION_MSG =
        "Exposes public Android broadcast intents so automation apps like Tasker, MacroDroid, or Automate can start, stop, toggle, pause (with custom minutes), or resume NullShield automatically based on triggers like opening an app or connecting Bluetooth."

    const val BACKUP_TITLE = "Backup & Restore (JSON)"
    const val BACKUP_MSG =
        "Exports all NullShield settings, Custom DNS profiles, Whitelist/Blacklist/Wildcard/Regex rules, DNS Rewrites, Quick Block services, Focus Schedule, Trusted Wi-Fi SSIDs, and per-app policies into a single portable JSON file (or restores them on any device)."

    const val FILTER_PROFILE_TITLE = "Filter Profile"
    const val FILTER_PROFILE_MSG =
        "Pre-selected combinations of trusted DNS blocklists:\n\n" +
        "• Light: Minimal footprint (StevenBlack + Peter Lowe), virtually zero false positives.\n" +
        "• Balanced (Recommended): Strong everyday ad & tracker blocking (HaGeZi Multi Normal + OISD Small).\n" +
        "• Strict: Maximum blocking (HaGeZi Pro + Threat Intelligence + OISD Big + AdGuard DNS).\n" +
        "• Custom: Automatically activated when you toggle individual lists or add custom URLs."

    const val SAFESEARCH_TITLE = "SafeSearch (DNS-Level)"
    const val SAFESEARCH_MSG =
        "Enforces SafeSearch across Google, Bing, and DuckDuckGo at the DNS layer by rewriting their domains to their official SafeSearch VIP addresses. Works across all browsers and apps without needing account sign-in."

    const val YOUTUBE_RESTRICTED_TITLE = "YouTube Restricted Mode"
    const val YOUTUBE_RESTRICTED_MSG =
        "Enforces YouTube's official Restricted Mode at the DNS layer by rewriting YouTube hostnames to Google's restrict.youtube.com endpoint, filtering mature videos and comments across apps and browsers."

    const val FOCUS_SCHEDULE_TITLE = "Focus Schedule"
    const val FOCUS_SCHEDULE_MSG =
        "Automatically activates selected Quick Block services (such as TikTok, Meta, Gambling, or Adult Content) only during specific hours of the day or night (supports overnight windows like 22:00 - 07:00). Evaluated locally in microseconds with zero background battery overhead."

    const val QUICK_BLOCK_TITLE = "Quick Block Services"
    const val QUICK_BLOCK_MSG =
        "One-tap switches to block entire platforms or OEM telemetry networks (TikTok, Meta, Xiaomi/HyperOS, Samsung, Gambling, Adult) instantly without downloading external blocklists. Always yields to your personal Whitelist and Temporary Allows."

    const val SYNC_TITLE = "Blocklist Sync & Atomic Rollback"
    const val SYNC_MSG =
        "Updates active blocklists every 24 hours via WorkManager using HTTP ETag / If-Modified-Since so unchanged lists are never re-downloaded. Every downloaded file is validated against HTML/captive-portal errors and compiled into a compact 64-bit binary hash index (blocklist.nsdb) with atomic swap and rollback protection."

    const val OVERLAP_TITLE = "Overlap & URL Health Check"
    const val OVERLAP_MSG =
        "• Overlap: Shows how many unique domains each active list actually contributes versus duplicates already covered by earlier lists — helps you disable redundant lists to save RAM.\n" +
        "• Health: Pings every enabled blocklist URL live to verify HTTP status and download speed, flagging dead or slow sources."

    const val DOMAIN_RULES_TITLE = "Whitelist, Blacklist, Wildcard & Regex"
    const val DOMAIN_RULES_MSG =
        "Strict evaluation priority: Temporary Allow > Whitelist > Blacklist > Anti-DoH > Quick Block / Schedule > External Lists.\n\n" +
        "Supported formats when adding a rule:\n" +
        "• Domain: example.com (exact or with all subdomains)\n" +
        "• Wildcard: *ads* or telemetry-*.app.com (use * as any characters)\n" +
        "• Regex: /^ad[0-9]+\\./ or regex:^track\\..*\\.net$"

    const val REWRITES_TITLE = "Local DNS Rewrites"
    const val REWRITES_MSG =
        "Maps any hostname directly to a custom local IPv4 or IPv6 address (for example: nas.local -> 192.168.1.50 or router.home -> 192.168.1.1). Answered locally in microseconds without ever querying upstream DNS."
}
