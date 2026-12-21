package com.nullshield.dns.ui

import android.content.Context
import com.google.android.material.dialog.MaterialAlertDialogBuilder

object HelpDialog {

    fun show(context: Context, title: String, message: String) {
        val app = context.applicationContext as? com.nullshield.dns.NullShieldApp
        val cfg = app?.configStore?.current
        val theme = com.nullshield.dns.ui.theme.AppThemeCatalog.byId(cfg?.themeId ?: com.nullshield.dns.ui.theme.AppThemeCatalog.DEFAULT_THEME_ID)
        val dp = context.resources.displayMetrics.density

        val root = android.widget.LinearLayout(context).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            val pad = (18 * dp).toInt()
            setPadding(pad, pad, pad, pad)
            val bg = if (theme.isLight) theme.surface else androidx.core.graphics.ColorUtils.blendARGB(theme.bg, theme.surface, 0.75f)
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.RECTANGLE
                cornerRadius = 20f * dp
                setColor(bg)
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), androidx.core.graphics.ColorUtils.setAlphaComponent(theme.accent, 155))
            }
        }

        val headerRow = android.widget.LinearLayout(context).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        val badge = android.widget.TextView(context).apply {
            text = "?"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(theme.accent)
            gravity = android.view.Gravity.CENTER
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(androidx.core.graphics.ColorUtils.blendARGB(theme.surface, theme.accent, 0.16f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), theme.accent)
            }
        }
        val tvTitle = android.widget.TextView(context).apply {
            text = title
            textSize = 16f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(theme.textPrimary)
            setPadding((10 * dp).toInt(), 0, 0, 0)
        }
        headerRow.addView(badge, android.widget.LinearLayout.LayoutParams((32 * dp).toInt(), (32 * dp).toInt()))
        headerRow.addView(tvTitle, android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(headerRow)

        val tvBody = android.widget.TextView(context).apply {
            text = message
            textSize = 13f
            setTextColor(theme.textSecondary)
            setLineSpacing(3f * dp, 1.08f)
            setPadding(0, (12 * dp).toInt(), 0, (14 * dp).toInt())
        }
        val scroll = android.widget.ScrollView(context).apply { addView(tvBody) }
        root.addView(scroll, android.widget.LinearLayout.LayoutParams(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(context).setView(root).create()

        val btnOk = android.widget.TextView(context).apply {
            text = if (cfg?.appLanguage == "hr") "RAZUMIJEM" else "GOT IT"
            textSize = 12f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            val onAccent = if (androidx.core.graphics.ColorUtils.calculateLuminance(theme.accent) > 0.45) android.graphics.Color.parseColor("#041510") else android.graphics.Color.WHITE
            setTextColor(onAccent)
            gravity = android.view.Gravity.CENTER
            setPadding((20 * dp).toInt(), (10 * dp).toInt(), (20 * dp).toInt(), (10 * dp).toInt())
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.accent)
            }
            setOnClickListener { dialog.dismiss() }
        }
        root.addView(btnOk, android.widget.LinearLayout.LayoutParams(
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { gravity = android.view.Gravity.END })

        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
            setLayout((context.resources.displayMetrics.widthPixels * 0.90f).toInt(), android.view.ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    // --- SETTINGS: APPEARANCE ---
    const val PUNYCODE_TITLE = "IDN / Punycode Anti-Phishing (xn--)"
    const val PUNYCODE_MSG = "Blocks internationalized homograph domains (starting with xn--) used in phishing attacks that visually mimic banks and trusted brands.\n\nRecommendation: ON. Whitelist overrides if needed."
    const val NRD_TITLE = "Newly Registered Domains (NRD)"
    const val NRD_MSG = "Enables the built-in Newly Registered / Dynamic DNS threat list. Freshly registered domains are the #1 source of phishing and malware campaigns.\n\nRecommendation: Optional (syncs automatically)."
    const val REBINDING_TITLE = "DNS Rebinding Protection (LAN Shield)"
    const val REBINDING_MSG = "Rejects external DNS replies that point to private local IP addresses (127.0.0.1, 10.x, 192.168.x), protecting your router, NAS, and cameras from browser-based LAN attacks.\n\nRecommendation: ON."
    const val BLOCK_AAAA_TITLE = "Block IPv6 AAAA Queries"
    const val BLOCK_AAAA_MSG = "Returns empty responses for IPv6 AAAA lookups, forcing apps to use IPv4. Useful on mobile networks with broken or slow IPv6 routing.\n\nRecommendation: OFF unless experiencing slow loading on 4G/5G."
    const val NEW_APP_ALERT_TITLE = "Quick Policy Alert for New Apps"
    const val NEW_APP_ALERT_MSG = "Shows a silent notification whenever a new app is installed so you can immediately choose Light, Bypass, or Kill-Switch without opening NullShield."
    const val DGA_TITLE = "DGA Anti-Malware Heuristic"
    const val DGA_MSG = "Locally analyzes domain names using Shannon entropy to detect randomly generated malware/C2 domains (e.g. xj92kqp1m8v.com) without needing external lists.\n\nRecommendation: Low or Off."
    const val WATCHLIST_TITLE = "Watchlist (Pinned Domains & Apps)"
    const val WATCHLIST_MSG = "Pin any domain or app from Logs or App Inspector to highlight its traffic with ★PIN and receive silent alerts whenever it connects in the background."
    const val LOG_RAM_TITLE = "Log Buffer & RAM Monitor"
    const val LOG_RAM_MSG = "Choose how many recent DNS queries stay in RAM (500 / 2,000 / 5,000) and inspect real-time heap, rule index, and cache memory usage."
    const val QR_TRANSFER_TITLE = "QR Share & Encrypted Backup"
    const val QR_TRANSFER_MSG = "Generate a QR code to transfer your Whitelist, Blacklist, TLDs, and DNS settings to another phone, or export an AES-256 password-encrypted JSON backup."
    const val PRIVACY_PACKS_TITLE = "One-Tap Privacy Packs"
    const val PRIVACY_PACKS_MSG = "Pre-curated domain shields for OEM Telemetry (Xiaomi/Samsung/Huawei), Smart TV & IoT, Crypto Miners, and Gambling — toggle with one tap."
    const val RULE_EXPIRY_TITLE = "Expiring Rules & Bulk Edit"
    const val RULE_EXPIRY_MSG = "Tap PERM/24H/7D/30D to create rules that automatically expire. Long-press any rule or app in the list to multi-select and bulk delete or bulk change policies."
    const val HOME_ASSIST_TITLE = "Safe Mode & What Broke?"
    const val HOME_ASSIST_MSG = "Safe Mode 10m temporarily drops filtering to Light and records which domains passed so you can whitelist them. What Broke? (60s) lists domains blocked in the last minute for 1-tap unblocking."
    const val WEEKLY_DIGEST_TITLE = "Privacy Digest & Screen-Off Report"
    const val WEEKLY_DIGEST_MSG = "Compares this week's blocked trackers against last week and tracks which apps secretly connect while your screen is turned off."
    const val LOGS_HEADER_TITLE = "DNS Logs (LIVE / GROUPED / ROOT)"
    const val LOGS_HEADER_MSG = "Tap LIVE to cycle between real-time stream, exact domain grouping, and ROOT (eTLD+1) grouping. Tap ALLOW/BLOCK for instant reclassification with UNDO, or tap any row for Deep Site Analyzer & RDAP/ASN."
    const val LOGS_QUICK_FILTER_TITLE = "Quick Log Filters (ALL+)"
    const val LOGS_QUICK_FILTER_MSG = "Cycles fast filters: NEW (first-seen domains), >150ms (slow queries), CNAME (cloaked trackers), TLD (blocked extensions), OFF-SCR (screen-off traffic), and PIN (watchlist)."
    const val LANGUAGE_TITLE = "App Language (EN / HR)"
    const val LANGUAGE_MSG = "Switches NullShield interface language between English and Croatian immediately."
    const val DAY_NIGHT_THEME_TITLE = "Auto Day / Night Theme Pair"
    const val DAY_NIGHT_THEME_MSG = "Automatically switches between your chosen Light theme during the day and Dark theme at night, following Android's system dark mode."
    const val HEALTH_SCORE_TITLE = "Security Health Score"
    const val HEALTH_SCORE_MSG = "Audits Private DNS, battery exemption, Always-On VPN, list freshness, and anti-phishing shields, giving a 0-100% score with 1-tap fixes."
    const val RETRY_THROTTLE_TITLE = "Retry Storm Auto-Throttle"
    const val RETRY_THROTTLE_MSG = "When an app aggressively retries blocked domains dozens of times per minute, NullShield responds with NXDOMAIN+SOA to quiet the storm and save battery."

    const val AUTO_PROTECT_TITLE = "Unprotected Auto-Protect Timer"
    const val AUTO_PROTECT_MSG = "Automatically re-enables NullShield after your chosen countdown whenever you manually stop protection, so you never accidentally stay unprotected."
    const val DNS_LEAK_TITLE = "DNS Leak Test"
    const val DNS_LEAK_MSG = "Queries an external Cloudflare trace endpoint over your active tunnel to confirm your network connection and active encrypted resolver."
    const val SPLIT_HORIZON_TITLE = "Split-Horizon LAN DNS"
    const val SPLIT_HORIZON_MSG = "Routes local domain suffixes (.local, .lan, .home or custom) directly to your router or local NAS DNS IP without sending them to public resolvers."
    const val CONFIG_PROFILES_TITLE = "Config Profiles (Home / Work / Travel)"
    const val CONFIG_PROFILES_MSG = "Saves complete snapshots of your Filter Profile, Upstream DNS, TLD blocks, Privacy Packs, and security toggles so you can switch setups in one tap."

    const val DNS_BENCHMARK_TITLE = "DNS Speed Benchmark"
    const val DNS_BENCHMARK_MSG =
        "Measures real-time DNS latency across all built-in and custom DoH, DoT, and UDP servers in parallel on your current network, ranks them fastest-first, and lets you apply the winner with one tap."

    const val TLD_BLOCKER_TITLE = "Block High-Risk TLDs"
    const val TLD_BLOCKER_MSG =
        "Instantly blocks entire top-level domains heavily abused for ads, spam, and phishing (.top, .xyz, .click, .zip, .mov, etc.) using O(1) suffix matching with zero memory overhead. Your Whitelist and Temporary Allow always take priority."

    const val NETWORK_PROFILE_TITLE = "Auto-Profile (Wi-Fi / Mobile)"
    const val NETWORK_PROFILE_MSG =
        "Automatically switches your active Filter Profile (Light, Balanced, or Strict) whenever your phone moves between Wi-Fi and Mobile Data — e.g. Strict on cellular to save data, Balanced on Wi-Fi."

    const val AUTO_BACKUP_TITLE = "Auto JSON Backup"
    const val AUTO_BACKUP_MSG =
        "Automatically writes an updated JSON backup of your settings, theme, button style, and whitelist/blacklist rules to a chosen file whenever you make changes."

    const val POWER_BUTTON_STYLE_TITLE = "Power Button Animation (20 Styles)"
    const val POWER_BUTTON_STYLE_MSG =
        "Choose from 20 distinct real-time Canvas animations for the center Power Button on the Home screen (Radar HUD, Plasma Pulse, Orbital Satellites, Hex Reactor, Sonic Equalizer, Quantum Atom, Chrono Gear, and more).\n\n" +
        "Tip: You can also long-press the center Power Button on the Home tab at any time to open the live animation picker directly."

    const val APP_THEME_TITLE = "App Theme (30 Styles)"
    const val APP_THEME_MSG =
        "Switches the entire app's visual layout, power shield design, card geometry, typography, bottom capsule, and Home Screen widget across 30 curated styles (10 Dark, 10 White, and 10 Gray). Each theme uses strictly its own cohesive palette.\n\n" +
        "Recommendation: Optional (Cyber Tactical HUD is default; Obsidian OLED saves the most battery on AMOLED displays).\n" +
        "Why: Lets you tailor NullShield for daylight readability, low-glare studio gray, or pure OLED night use with zero filtering overhead."

    const val ALWAYS_ON_TITLE = "Always-On Auto-Recovery (99.9%)"
    const val ALWAYS_ON_MSG =
        "Keeps NullShield active continuously unless you explicitly tap Power to turn it off. Combines a 15-minute WorkManager watchdog, task-removal hook, and automatic crash recovery (~1.5s restart with anti-loop protection) while tracking live Uptime and total recoveries.\n\n" +
        "Recommendation: Strongly Recommended (ON).\n" +
        "Why: Guarantees near-99.9% availability even if the OS kills background apps or an unexpected error occurs, while still letting you stop protection with one tap whenever you want."

    const val SYSTEM_ALWAYS_ON_VPN_TITLE = "System Always-On VPN"
    const val SYSTEM_ALWAYS_ON_VPN_MSG =
        "Opens Android's native VPN settings where you can tap the gear icon next to NullShield and enable 'Always-on VPN'.\n\n" +
        "Recommendation: Strongly Recommended (ON).\n" +
        "Why: This is Android's highest-priority OS mechanism — the kernel itself immediately restarts NullShield's VPN service if the process is ever reclaimed under memory pressure."

    const val OEM_AUTOSTART_TITLE = "OEM Autostart (Xiaomi / HyperOS / MIUI)"
    const val OEM_AUTOSTART_MSG =
        "Opens your device manufacturer's background Autostart permission screen (with automatic fallback to App Details).\n\n" +
        "Recommendation: Strongly Recommended on Xiaomi, Redmi, POCO, Oppo, and Vivo phones.\n" +
        "Why: OEM ROMs block BOOT_COMPLETED and background restarts by default until Autostart is explicitly granted for NullShield."

    const val HOME_CARDS_TITLE = "Customize Home Cards"
    const val HOME_CARDS_MSG =
        "Choose which telemetry and shortcut cards appear on the Home screen (Block Rate, 24h/7d Chart, Active DNS, Top Insights, Recent Blocked).\n\n" +
        "Recommendation: Optional (customize to taste).\n" +
        "Why: Hiding unused cards makes the Home screen shorter and cleaner while keeping all background filtering and logging active."

    // --- SETTINGS: DNS & ENGINE ---
    const val PRIMARY_DNS_TITLE = "Primary Upstream DNS"
    const val PRIMARY_DNS_MSG =
        "The DNS resolver NullShield forwards allowed (non-blocked) queries to.\n" +
        "• DoH / DoT: Encrypts DNS queries so ISPs and public Wi-Fi cannot inspect or hijack them.\n" +
        "• UDP/53: Unencrypted, lowest raw latency.\n" +
        "• Custom Profiles: Save personal endpoints (NextDNS, ControlD, local Pi-hole).\n\n" +
        "Recommendation: Recommended — Cloudflare DoH (1.1.1.1) or Quad9 DoH (9.9.9.9).\n" +
        "Why: Encrypted DoH with HTTP Keep-Alive gives fast responses and privacy without breaking local blocklists. Choose Quad9 if you want extra server-side malware filtering."

    const val FALLBACK_DNS_TITLE = "Fallback DNS Resolver"
    const val FALLBACK_DNS_MSG =
        "A backup resolver used automatically whenever your Primary Upstream DNS times out or fails (for example, during Wi-Fi to 4G/5G handoffs or temporary resolver outages).\n\n" +
        "Recommendation: Recommended (ON — e.g. Cloudflare UDP 1.1.1.1 or Quad9 UDP).\n" +
        "Why: Prevents sudden 'No Internet' stalls when switching networks or if an encrypted DoH/DoT endpoint briefly hiccups."

    const val BLOCK_MODE_TITLE = "Blocked Response Mode"
    const val BLOCK_MODE_MSG =
        "Controls what DNS answer NullShield returns when a domain is blocked:\n" +
        "• 0.0.0.0 / :: (Zero IP): Returns an unspecified IP address so apps abort the connection immediately.\n" +
        "• NXDOMAIN: Tells apps the domain does not exist (with a synthetic SOA record).\n\n" +
        "Recommendation: Recommended — 0.0.0.0 / :: (Zero IP).\n" +
        "Why: Fastest drop with the lowest chance of triggering aggressive client retry loops. Switch to NXDOMAIN only if a specific app freezes on 0.0.0.0."

    const val SWR_CACHE_TITLE = "Stale-While-Revalidate Cache"
    const val SWR_CACHE_MSG =
        "When a cached DNS record's TTL expires, NullShield immediately returns the recent cached IP (~0 ms) so apps don't wait on the network, while silently refreshing the record in the background.\n\n" +
        "Recommendation: Recommended (ON).\n" +
        "Why: Noticeably speeds up opening websites and apps while cutting redundant mobile DNS traffic. Disable only if you work with rapidly changing local LAN IPs."

    const val HTTPS_SVCB_TITLE = "Block HTTPS / SVCB Queries"
    const val HTTPS_SVCB_MSG =
        "Returns an immediate empty (NODATA) answer for DNS Type 65 (HTTPS) and Type 64 (SVCB) queries, forcing standard A/AAAA resolution instead of alternative HTTP/3 (QUIC) or ECH parameters.\n\n" +
        "Recommendation: Optional (OFF by default; turn ON if ads slip through in Chrome).\n" +
        "Why: Stops browsers and ad SDKs from discovering alternate QUIC/ECH routes that can bypass filters, at the minor cost of disabling ECH/HTTP3 upgrade hints."

    const val CNAME_CLOAKING_TITLE = "CNAME Cloaking Protection"
    const val CNAME_CLOAKING_MSG =
        "Inspects upstream DNS CNAME chains to catch third-party trackers disguised behind first-party subdomains (e.g., metrics.site.com -> tracker.adtech.com).\n\n" +
        "Recommendation: Recommended (ON).\n" +
        "Why: Closes one of the most common loopholes used by modern news sites and analytics SDKs with negligible CPU overhead."

    const val ANTI_DOH_TITLE = "Anti-DoH Bypass Protection"
    const val ANTI_DOH_MSG =
        "Blocks well-known DoH bootstrap and browser canary domains (use-application-dns.net, dns.google, mask.icloud.com, cloudflare-dns.com) inside the VPN tunnel so apps fall back to NullShield. NullShield's own upstream DoH is unaffected.\n\n" +
        "Recommendation: Recommended (ON) if you use Chrome, Firefox, or social apps.\n" +
        "Why: Prevents apps with built-in DoH from silently bypassing NullShield's blocklists. Turn OFF only if you intentionally run a separate DNS app."

    const val IPV6_TITLE = "IPv6 DNS Filtering"
    const val IPV6_MSG =
        "Routes virtual IPv6 DNS queries (AAAA) through the local VPN tunnel alongside IPv4 queries.\n\n" +
        "Recommendation: Recommended (ON).\n" +
        "Why: Modern 4G/5G and fiber routers are dual-stack; without IPv6 filtering, ads and trackers can leak over AAAA queries and bypass your blocklists."

    const val AUTO_BOOT_TITLE = "Auto-start on Device Boot"
    const val AUTO_BOOT_MSG =
        "Automatically restarts NullShield's DNS-only VPN right after your phone reboots or updates.\n\n" +
        "Recommendation: Recommended (ON).\n" +
        "Why: Guarantees continuous protection without remembering to reopen the app after every phone restart."

    const val CAPTIVE_PORTAL_TITLE = "Auto-bypass on Captive Portal"
    const val CAPTIVE_PORTAL_MSG =
        "Automatically switches NullShield to pass-through mode when Android detects a public Wi-Fi sign-in page (hotels, airports, cafes), then resumes filtering once connected.\n\n" +
        "Recommendation: Recommended (ON).\n" +
        "Why: Prevents public Wi-Fi login screens from failing to load due to blocked redirects or custom DNS."

    const val TRUSTED_WIFI_TITLE = "Trusted Wi-Fi (Auto-pause)"
    const val TRUSTED_WIFI_MSG =
        "Automatically pauses NullShield filtering when connected to selected Wi-Fi SSIDs, and resumes automatically when you leave those networks.\n\n" +
        "Recommendation: Optional (ON only if your home/office router already runs Pi-hole or AdGuard Home).\n" +
        "Why: Avoids double DNS filtering on networks that already block ads at the router; otherwise leave OFF so you stay protected on Wi-Fi too."

    const val BATTERY_OPT_TITLE = "Battery Optimization"
    const val BATTERY_OPT_MSG =
        "Exempts NullShield from Android Doze and aggressive OEM background killers (Xiaomi/HyperOS, Samsung).\n\n" +
        "Recommendation: Strongly Recommended (Unrestricted).\n" +
        "Why: Prevents the OS from freezing the local VPN tunnel in the background, which would otherwise cause sudden DNS stalls or lost internet."

    const val STATUS_NOTIF_TITLE = "Show Status in Notification"
    const val STATUS_NOTIF_MSG =
        "Controls whether NullShield displays a live status notification with your protection state, today's blocked count, and quick Pause/Stop buttons, or switches to an invisible silent tunnel stub with no icon or text.\n\n" +
        "Recommendation: Recommended (ON by default; switch OFF if you prefer a completely clean notification shade).\n" +
        "Why: Turning it ON gives 1-tap Pause/Stop and live blocked count from anywhere; turning it OFF removes the icon and status text while keeping the VPN active."

    const val OEM_GUIDE_TITLE = "Device Setup Guide (OEM & OS)"
    const val OEM_GUIDE_MSG =
        "Automatically detects your phone manufacturer (Xiaomi/HyperOS, Samsung One UI, Oppo/OnePlus, Huawei/Honor, Vivo, or Pixel/AOSP) and Android version, showing exact menu paths and 1-tap shortcuts to guarantee 99.9% Always-On stability. Use 'Switch Brand' to preview instructions for another phone before sharing the APK.\n\n" +
        "Recommendation: Strongly Recommended during first-time setup.\n" +
        "Why: Android OEMs place Battery Unrestricted, Autostart, Always-on VPN, and Private DNS under different menus; completing these 3–4 quick steps prevents the OS from ever pausing NullShield."

    const val APP_CONTROL_TITLE = "Per-App Control (4 Levels)"
    const val APP_CONTROL_MSG =
        "Tap any app to choose one of 4 filtering modes:\n" +
        "• FULL (default): All active blocklists + CNAME Cloaking + Anti-DoH + HTTPS/SVCB + Quick Block.\n" +
        "• LIGHT (Android 10+): Ad-only HaGeZi Multi Light list + your User Whitelist & Blacklist; skips aggressive filters (CNAME, Anti-DoH, HTTPS/SVCB, Quick Block) so sensitive shopping/news/streaming apps never break.\n" +
        "• BYPASS (Pass-through): Excludes the app completely from the VPN tunnel (0% filtering).\n" +
        "• BLOCK ALL (Android 10+): DNS Kill-Switch blocking all internet lookups for that app.\n\n" +
        "Recommendation: Recommended — use LIGHT before BYPASS when an app misbehaves.\n" +
        "Why: LIGHT fixes broken logins or shopping links while still blocking standard banner ads, whereas BYPASS is best reserved for banking, casting, or LAN apps."

    const val APP_LOCK_TITLE = "Biometric / PIN App Lock"
    const val APP_LOCK_MSG =
        "Requires fingerprint, face unlock, or device PIN when opening NullShield after 30 seconds in the background.\n\n" +
        "Recommendation: Optional (Recommended on shared devices or for parental control).\n" +
        "Why: Prevents others from turning off protection or editing rules; skip if only you use the phone and want instant access."

    // --- SETTINGS: DIAGNOSTICS & TOOLS ---
    const val SELF_TEST_TITLE = "Shield & DNS Self-Test"
    const val SELF_TEST_MSG =
        "Checks VPN status, Private DNS conflicts, engine flags, live ad-block verification (ad.doubleclick.net), and real latency (ms) of Primary & Fallback DNS.\n\n" +
        "Recommendation: Recommended after changing DNS or filter lists.\n" +
        "Why: Confirms in 2 seconds that your tunnel is actually blocking ads and that your chosen upstream resolver is fast and reachable."

    const val RULE_TESTER_TITLE = "Domain / Rule Tester"
    const val RULE_TESTER_MSG =
        "Tests any domain against your live ruleset and reports the exact matched rule and lookup speed in microseconds.\n\n" +
        "Recommendation: Recommended for troubleshooting.\n" +
        "Why: Instantly tells you why a website or app feature is blocked (or allowed) so you can fix it with a targeted rule instead of disabling protection."

    const val CLEAR_CACHE_TITLE = "Clear DNS Cache"
    const val CLEAR_CACHE_MSG =
        "Immediately empties NullShield's in-memory LRU and SWR DNS cache.\n\n" +
        "Recommendation: Use only when needed.\n" +
        "Why: Useful if a site just moved servers or after manual network changes; clearing unnecessarily temporarily removes cached 0 ms lookups."

    const val RESET_STATS_TITLE = "Reset Statistics"
    const val RESET_STATS_MSG =
        "Resets daily, 7-day, 24h chart, data saved, and Top Domains/Apps counters to zero without touching your rules or settings.\n\n" +
        "Recommendation: Optional (use after major profile changes).\n" +
        "Why: Handy if you want clean measurements after switching blocklists, otherwise keep history for 7-day trend insights."

    const val CHECK_UPDATES_TITLE = "Check for Updates (GitHub)"
    const val CHECK_UPDATES_MSG =
        "Checks GitHub Releases for your configured repository and lets you download and install newer signed APKs directly.\n\n" +
        "Recommendation: Recommended whenever you publish a new GitHub Release.\n" +
        "Why: Faster than manually downloading and unzipping APK artifacts in a browser, while preserving all settings via the same signing key."

    const val AUTOMATION_TITLE = "Tasker / MacroDroid Intents"
    const val AUTOMATION_MSG =
        "Public broadcast actions allowing Tasker, MacroDroid, or Automate to start, stop, toggle, pause, or resume NullShield automatically.\n\n" +
        "Recommendation: Optional (for automation power users).\n" +
        "Why: Great if you want automatic pauses for specific apps or car Bluetooth; has zero background cost when unused."

    const val BACKUP_TITLE = "Backup & Restore (JSON)"
    const val BACKUP_MSG =
        "Exports or restores all settings, Custom DNS profiles, Whitelist/Blacklist/Wildcard/Regex rules, Rewrites, Quick Blocks, Schedule, Trusted Wi-Fi, and Per-App policies.\n\n" +
        "Recommendation: Recommended before switching phones or resetting.\n" +
        "Why: Saves your tuned ruleset and custom DNS profiles in one portable JSON file."

    // --- FILTERS ---
    const val FILTER_PROFILE_TITLE = "Filter Profile"
    const val FILTER_PROFILE_MSG =
        "Quick presets of curated blocklists:\n" +
        "• Light: Minimal footprint, near-zero false positives.\n" +
        "• Balanced (Default): HaGeZi Multi Normal + Threat Intelligence (Medium) + Native Xiaomi.\n" +
        "• Strict: Heavy blocking (HaGeZi Pro + Threat Intel + OISD Big + AdGuard).\n" +
        "• Custom: Your own mix of individual lists.\n\n" +
        "Recommendation: Recommended — Balanced (pre-selected out of the box).\n" +
        "Why: Gives maximum real-world blocking with minimal RAM usage and almost no broken apps."

    const val SAFESEARCH_TITLE = "SafeSearch (Google, Bing, DDG)"
    const val SAFESEARCH_MSG =
        "Enforces SafeSearch at the DNS layer across Google, Bing, and DuckDuckGo by rewriting their domains to official SafeSearch VIP addresses.\n\n" +
        "Recommendation: Optional (OFF by default; Recommended for family/kids devices).\n" +
        "Why: Forces explicit-content filtering across all browsers without account sign-in; leave OFF if you want unfiltered search results."

    const val YOUTUBE_RESTRICTED_TITLE = "YouTube Restricted Mode"
    const val YOUTUBE_RESTRICTED_MSG =
        "Enforces YouTube's official Restricted Mode at the DNS layer via restrict.youtube.com, filtering mature videos and hiding comments.\n\n" +
        "Recommendation: Optional (OFF by default; Recommended only for kids devices).\n" +
        "Why: Hides comments and many non-explicit videos on normal adult accounts, so enable only when strict content filtering is desired."

    const val FOCUS_SCHEDULE_TITLE = "Focus Schedule"
    const val FOCUS_SCHEDULE_MSG =
        "Automatically blocks selected Quick Block services (TikTok, Meta, Gambling, Adult) during chosen hours, including overnight windows (e.g., 22:00 - 07:00).\n\n" +
        "Recommendation: Optional (Recommended if you want distraction-free work or sleep hours).\n" +
        "Why: Evaluated locally in microseconds with zero background alarms or battery drain."

    const val QUICK_BLOCK_TITLE = "Quick Block Services"
    const val QUICK_BLOCK_MSG =
        "One-tap switches to block major platforms or OEM telemetry (TikTok, Meta, Xiaomi, Samsung, Gambling, Adult) without downloading external lists.\n\n" +
        "Recommendation: Recommended — enable OEM Telemetry for your phone brand; others Optional.\n" +
        "Why: Cuts background vendor tracking immediately while keeping full control over social or entertainment platforms."

    const val SYNC_TITLE = "Blocklist Sync & Atomic Rollback"
    const val SYNC_MSG =
        "Updates active blocklists every 24h via WorkManager using HTTP ETag / If-Modified-Since, validates against HTML errors, and swaps the binary hash database atomically with rollback protection.\n\n" +
        "Recommendation: Recommended (keep Wi-Fi / unmetered only ON).\n" +
        "Why: Keeps protection current against newly registered ad/phishing domains while saving mobile data and preventing broken updates."

    const val OVERLAP_TITLE = "Overlap & URL Health Check"
    const val OVERLAP_MSG =
        "• Overlap: Shows how many unique domains each active list adds versus duplicates already covered by other lists.\n" +
        "• Health: Pings every enabled blocklist URL live to flag dead or slow sources.\n\n" +
        "Recommendation: Recommended after enabling 3+ lists.\n" +
        "Why: Helps you remove redundant lists (often 70–90% duplicates) to keep RAM usage and sync time minimal."

    // --- RULES ---
    const val DOMAIN_RULES_TITLE = "Whitelist, Blacklist, Wildcard & Regex"
    const val DOMAIN_RULES_MSG =
        "Priority: Temporary Allow > Whitelist > Blacklist > Anti-DoH > Quick Block / Schedule > External Lists.\n" +
        "Formats: domain.com, *wildcard*, or /^ad[0-9]+\\./\n\n" +
        "Recommendation: Recommended for fine-tuning.\n" +
        "Why: Lets you unblock a single broken link permanently (Whitelist) or block rotating ad subdomains (Wildcard/Regex) without changing your whole filter profile."

    const val REWRITES_TITLE = "Local DNS Rewrites"
    const val REWRITES_MSG =
        "Maps any custom hostname directly to a local IPv4/IPv6 address (e.g., nas.local -> 192.168.1.50) locally in microseconds.\n\n" +
        "Recommendation: Optional (Recommended if you host a NAS, Home Assistant, or local servers).\n" +
        "Why: Lets you reach home/office devices by easy names without setting up a separate local DNS server."
}
