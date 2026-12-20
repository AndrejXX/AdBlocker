# NullShield (v1.1.0)

Lightweight, native Android DNS ad & tracker blocker (`com.nullshield.dns`) combining a fast zero-bloat Kotlin DNS engine with a BlockAds-inspired dark UI, Floating Capsule navigation, 7 Accent themes, and Shizuku (Wireless Debugging / ADB) integration.

## Highlights
- **DNS-Only Local VPN (`VpnService`)**: Routes only virtual DNS queries through TUN; app traffic goes directly at full speed.
- **Shizuku ADB Integration (No Root Required)**:
  - Automatically turns off Android Private DNS while NullShield VPN is active and restores it on disconnect.
  - Optional **VPN-Free Mode** using Shizuku to manage system Private DNS (DoT) when you need the VPN slot for another app.
  - One-tap system battery optimization (`deviceidle`) whitelist.
  - Seamless fallback to standard DNS-only VPN whenever Shizuku is not running.
- **Compact 64-bit Compiled Hash Engine**: Compiles 300,000+ domains into `blocklist.nsdb` for microsecond lookups and low RAM usage.
- **BlockAds-Inspired Dark UI**: `#0D1117` / `#161B22` palette, pulsing circular PowerButton, Floating Capsule 5-tab navigation (Home, Filters, Rules, Logs, Settings), Block Rate card, Recent Blocked on Home, and 7 Accent Colors.

## GitHub Actions & `adblock-update.zip`
1. Push repository files to `main` — GitHub Actions builds a signed Release APK (`NullShield-v1.1.0-b2`).
2. For future updates, upload `adblock-update.zip` to the repository root on `main`; the workflow automatically unpacks, commits (`[skip ci]`), and builds a signed APK using `signing/nullshield.jks`.
