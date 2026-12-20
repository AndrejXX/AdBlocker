# NullShield (v2.1.1)

Lightweight, native Android DNS-only local VPN ad & tracker blocker (`com.nullshield.dns`).

## Highlights
- **DNS-Only Local VPN (`VpnService`)**: Routes only virtual DNS queries through TUN; app data goes directly at full speed.
- **28 Curated Popular Blocklists**: HaGeZi Multi (Light/Normal/Pro/Pro++/Ultimate), OISD Small/Big, AdGuard DNS, 1Hosts, Threat Intelligence, URLhaus, Phishing Army, OEM Telemetry (Xiaomi/Samsung/Windows/Apple), plus custom URLs, Overlap Analysis, and URL Health Check.
- **Fast Engine**: 64-bit compiled binary hash index (`blocklist.nsdb`), Stale-While-Revalidate cache, HTTP Keep-Alive DoH, concurrent pooled DoT, automatic Fallback DNS, CNAME Cloaking protection, Anti-DoH Bypass, HTTPS/SVCB blocking, SafeSearch/YouTube Restricted Mode, Wildcard/Regex rules, Local DNS Rewrites, and Per-App Bypass/Kill-Switch.
- **Modern Dark UI**: BlockAds-inspired dark theme, Floating Capsule 5-tab navigation, 7 Accent Colors, 24h/7d Canvas Activity Chart, Retry Storm detector, Home Screen Widget, Biometric/PIN App Lock, in-app GitHub Releases updater, Tasker/MacroDroid intents, and contextual `?` help on every setting.
