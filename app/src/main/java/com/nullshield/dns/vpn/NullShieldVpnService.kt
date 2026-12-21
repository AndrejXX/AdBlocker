package com.nullshield.dns.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import com.nullshield.dns.data.DnsProtocol
import android.os.PowerManager
import android.service.quicksettings.TileService
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.NetworkTransportType
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.engine.DnsCodec
import com.nullshield.dns.engine.DnsUpstreamResolver
import com.nullshield.dns.engine.IpPacketCodec
import com.nullshield.dns.engine.ParsedUdpDnsPacket
import com.nullshield.dns.ui.MainActivity
import com.nullshield.dns.widget.NullShieldWidgetProvider
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.launch
import com.nullshield.dns.data.UpstreamPreset

class NullShieldVpnService : VpnService() {

    private val app: NullShieldApp
        get() = application as NullShieldApp

    private val running = AtomicBoolean(false)
    private val tunWriteLock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunOutputStream: FileOutputStream? = null

    @Volatile
    private var readerThread: Thread? = null

    @Volatile
    private var workerPool: ExecutorService? = null

    @Volatile
    private var upstreamResolver: DnsUpstreamResolver? = null

    @Volatile
    private var pauseUntilMs: Long = 0L

    @Volatile
    private var lastNotifUpdateMs: Long = 0L

    @Volatile
    private var lastWidgetUpdateMs: Long = 0L

    @Volatile
    private var lastNetworkHandle: Long = -1L

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var connectivityManager: ConnectivityManager? = null
    private var powerManager: PowerManager? = null

    @Volatile
    private var safeModeUntilMs: Long = 0L

    private val safeModeEndRunnable = Runnable {
        safeModeUntilMs = 0L
        RuntimeState.setSafeMode(0L, 0L)
        if (running.get()) {
            updateNotification(force = true)
            refreshTileAndWidget(force = true)
        }
    }

    private val resumeRunnable = Runnable {
        if (running.get()) {
            pauseUntilMs = 0L
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L)
            updateNotification(force = true)
            refreshTileAndWidget(force = true)
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
        registerNetworkMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // System restarted a sticky service with null intent -> treat as automatic recovery
        if (intent == null) {
            val cfg = app.configStore.current
            if (cfg.alwaysOnEnabled && cfg.userDesiredActive) {
                startOrRestartTunnel(isRecovery = true)
                return START_STICKY
            } else {
                stopSelf()
                return START_NOT_STICKY
            }
        }

        when (intent.action) {
            ACTION_STOP -> {
                stopVpnInternal(userInitiated = true)
                return START_NOT_STICKY
            }
            ACTION_PAUSE -> {
                val mins = intent.getIntExtra(EXTRA_PAUSE_MINUTES, 15).coerceIn(1, 240)
                if (running.get()) {
                    val now = System.currentTimeMillis()
                    val until = now + mins * 60_000L
                    pauseUntilMs = until
                    safeModeUntilMs = 0L
                    mainHandler.removeCallbacks(safeModeEndRunnable)
                    mainHandler.removeCallbacks(resumeRunnable)
                    mainHandler.postDelayed(resumeRunnable, mins * 60_000L)
                    RuntimeState.setVpnStatus(VpnStatus.PAUSED, until, now)
                    app.activityLog.persistStatsAsync()
                    updateNotification(force = true)
                    refreshTileAndWidget(force = true)
                }
                return START_STICKY
            }
            ACTION_EXTEND_PAUSE -> {
                val addMins = intent.getIntExtra(EXTRA_PAUSE_MINUTES, 5).coerceIn(1, 120)
                if (running.get() && RuntimeState.current.vpnStatus == VpnStatus.PAUSED) {
                    val now = System.currentTimeMillis()
                    val base = maxOf(pauseUntilMs, now)
                    val until = base + addMins * 60_000L
                    pauseUntilMs = until
                    val started = RuntimeState.current.pauseStartedAtMs.takeIf { it > 0L } ?: now
                    mainHandler.removeCallbacks(resumeRunnable)
                    mainHandler.postDelayed(resumeRunnable, (until - now).coerceAtLeast(1000L))
                    RuntimeState.setVpnStatus(VpnStatus.PAUSED, until, started)
                    updateNotification(force = true)
                    refreshTileAndWidget(force = true)
                }
                return START_STICKY
            }
            ACTION_RESUME -> {
                if (running.get()) {
                    mainHandler.removeCallbacks(resumeRunnable)
                    pauseUntilMs = 0L
                    RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L)
                    updateNotification(force = true)
                    refreshTileAndWidget(force = true)
                }
                return START_STICKY
            }
            ACTION_SAFE_MODE -> {
                val mins = intent.getIntExtra(EXTRA_PAUSE_MINUTES, 10).coerceIn(1, 60)
                if (running.get()) {
                    val now = System.currentTimeMillis()
                    val until = now + mins * 60_000L
                    safeModeUntilMs = until
                    pauseUntilMs = 0L
                    mainHandler.removeCallbacks(resumeRunnable)
                    mainHandler.removeCallbacks(safeModeEndRunnable)
                    mainHandler.postDelayed(safeModeEndRunnable, mins * 60_000L)
                    app.activityLog.clearSafeModePassed()
                    RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L)
                    RuntimeState.setSafeMode(now, until)
                    if (!app.domainEngine.hasLightDatabaseOnDisk()) {
                        app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
                    }
                    updateNotification(force = true)
                    refreshTileAndWidget(force = true)
                }
                return START_STICKY
            }
            ACTION_EXIT_SAFE_MODE -> {
                mainHandler.removeCallbacks(safeModeEndRunnable)
                safeModeUntilMs = 0L
                RuntimeState.setSafeMode(0L, 0L)
                if (running.get()) {
                    updateNotification(force = true)
                    refreshTileAndWidget(force = true)
                }
                return START_STICKY
            }
            ACTION_REFRESH_NOTIFICATION -> {
                if (running.get()) {
                    updateNotification(force = true)
                }
                return START_STICKY
            }
            ACTION_RELOAD -> {
                if (running.get()) {
                    startOrRestartTunnel(isRecovery = false)
                }
                return START_STICKY
            }
            else -> {
                val isRecovery = intent.getBooleanExtra(EXTRA_IS_RECOVERY, false)
                startOrRestartTunnel(isRecovery = isRecovery)
                return START_STICKY
            }
        }
    }

    private fun startOrRestartTunnel(isRecovery: Boolean) {
        app.cancelUnprotectedAutoProtect()
        if (prepare(this) != null) {
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
            refreshTileAndWidget(force = true)
            stopSelf()
            return
        }

        val notif = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        closeTunnelResources()

        val config = app.configStore.current

        val builder = Builder()
            .setSession("NullShield DNS")
            .setMtu(1500)
            .setBlocking(true)
            .addAddress(VPN_IPV4_ADDRESS, 32)
            .addDnsServer(VPN_IPV4_DNS)
            .addRoute(VPN_IPV4_DNS, 32)

        if (config.ipv6Enabled) {
            try {
                builder.addAddress(VPN_IPV6_ADDRESS, 128)
                builder.addDnsServer(VPN_IPV6_DNS)
                builder.addRoute(VPN_IPV6_DNS, 128)
            } catch (_: Exception) {
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
        }

        for (pkg in config.excludedPackages) {
            if (pkg == packageName) continue
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }

        val pfd = try {
            builder.establish()
        } catch (_: Exception) {
            null
        }

        if (pfd == null) {
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
            refreshTileAndWidget(force = true)
            stopSelf()
            return
        }

        vpnInterface = pfd
        tunOutputStream = FileOutputStream(pfd.fileDescriptor)
        upstreamResolver = DnsUpstreamResolver(protectDatagram = { sock -> protect(sock) })
        workerPool = ThreadPoolExecutor(
            2,
            12,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(128),
            { r -> Thread(r, "NullShield-DNS-Worker").apply { isDaemon = true } },
            ThreadPoolExecutor.DiscardOldestPolicy()
        ).apply { allowCoreThreadTimeOut(true) }
        running.set(true)

        val now = System.currentTimeMillis()
        app.configStore.update { cfg ->
            val startedAt = if (cfg.sessionStartedAtMs > 0L && (isRecovery || cfg.userDesiredActive)) {
                cfg.sessionStartedAtMs
            } else {
                now
            }
            cfg.copy(
                userDesiredActive = true,
                sessionStartedAtMs = startedAt,
                autoRecoveryCount = if (isRecovery) cfg.autoRecoveryCount + 1 else cfg.autoRecoveryCount,
                lastRecoveryMs = if (isRecovery) now else cfg.lastRecoveryMs
            )
        }

        if (pauseUntilMs > now) {
            RuntimeState.setVpnStatus(VpnStatus.PAUSED, pauseUntilMs)
        } else {
            pauseUntilMs = 0L
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L)
        }

        RuntimeState.refreshSystemNetworkFlags(this)
        VpnWatchdogScheduler.ensureScheduled(this)
        updateNotification(force = true)
        refreshTileAndWidget(force = true)

        val reader = Thread({ runTunLoop(pfd) }, "NullShield-TUN-Reader")
        reader.isDaemon = true
        readerThread = reader
        reader.start()
    }

    private fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(4096)

        while (running.get() && vpnInterface === pfd) {
            val length = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (length <= 0) continue

            val parsed = IpPacketCodec.parseUdpDnsPacket(buffer, length) ?: continue
            val pool = workerPool ?: break
            try {
                pool.execute { handleDnsPacket(parsed, pfd) }
            } catch (_: Exception) {
            }
        }

        // Self-healing: if the TUN loop aborted unexpectedly while protection is still desired, trigger recovery
        if (running.get() && vpnInterface === pfd) {
            val cfg = app.configStore.current
            if (cfg.alwaysOnEnabled && cfg.userDesiredActive) {
                VpnWatchdogScheduler.scheduleImmediateRecovery(this, delayMs = 1500L, reason = "tun_eof")
            }
        }
    }

    private fun handleDnsPacket(packet: ParsedUdpDnsPacket, activePfd: ParcelFileDescriptor) {
        val startNs = System.nanoTime()
        val query = DnsCodec.parseQuery(packet.dnsPayload)
        if (query == null) {
            forwardRawUpstream(packet, activePfd)
            return
        }

        val (appPkg, appLabel) = resolvePacketOwnerApp(packet)
        val config = app.configStore.current
        val runtime = RuntimeState.current
        val nowMs = System.currentTimeMillis()
        val isPaused = pauseUntilMs > nowMs
        val isSafeMode = safeModeUntilMs > nowMs
        val isCaptiveBypass = config.autoPauseCaptivePortal && runtime.captivePortalDetected
        val isTrustedWifiBypass = config.trustedWifiEnabled && runtime.trustedWifiBypass
        val isScreenOff = powerManager?.let { !it.isInteractive } ?: false

        val normDomain = query.domain.trimEnd('.').lowercase(java.util.Locale.ROOT)
        val isWatchlisted = (config.watchlistDomains.isNotEmpty() && config.watchlistDomains.any { normDomain == it || normDomain.endsWith(".$it") }) ||
            (appPkg.isNotBlank() && appPkg in config.watchlistApps)

        if (isWatchlisted) {
            val who = if (appLabel.isNotBlank()) appLabel else normDomain
            app.notifyWatchlistHit(
                title = "Watchlist: $who",
                detail = "${query.domain} (${if (isScreenOff) "Screen Off" else "Active"})",
                throttleKey = if (appPkg in config.watchlistApps) "app:$appPkg" else "dom:$normDomain"
            )
        }

        fun resolvePrimaryForApp(cfg: com.nullshield.dns.data.AppConfig): UpstreamPreset {
            val customId = if (appPkg.isNotBlank()) cfg.appCustomDnsMap[appPkg] else null
            if (!customId.isNullOrBlank()) {
                val found = UpstreamPresets.allAvailable(cfg).firstOrNull { it.id == customId }
                if (found != null) return found
            }
            return UpstreamPresets.resolve(cfg)
        }

        if (isPaused || isCaptiveBypass || isTrustedWifiBypass) {
            val primary = resolvePrimaryForApp(config)
            val fallback = UpstreamPresets.resolveFallback(config)
            val res = upstreamResolver?.resolveWithFallback(packet.dnsPayload, primary, fallback)
            val resp = res?.response ?: DnsCodec.buildServFail(packet.dnsPayload)
            writeBackToTun(packet, resp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            val reason = when {
                isCaptiveBypass -> DnsReason.CAPTIVE_PORTAL
                isTrustedWifiBypass -> DnsReason.TRUSTED_WIFI
                else -> DnsReason.PAUSED
            }
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, reason, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            return
        }

        val isScheduledAppBlock = config.scheduleEnabled &&
            appPkg.isNotBlank() &&
            appPkg in config.scheduleAppPackages &&
            app.domainEngine.isScheduleActiveNow()

        if ((appPkg.isNotBlank() && appPkg in config.blockedPackages) || isScheduledAppBlock) {
            val isStormApp = config.retryStormAutoThrottleEnabled &&
                appPkg.isNotBlank() &&
                app.activityLog.stats.value.retryStormAlert?.appPackage == appPkg
            val effectiveMode = if (isStormApp) BlockMode.NXDOMAIN else config.blockMode
            val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, effectiveMode)
            writeBackToTun(packet, blockedResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, DnsReason.APP_BLOCKED, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            updateNotification(force = false)
            refreshTileAndWidget(force = false)
            return
        }

        val rewrite = app.domainEngine.lookupRewrite(query.domain)
        if (rewrite != null) {
            val rwResp = DnsCodec.buildRewriteResponse(query, packet.dnsPayload, rewrite.targetIp)
            writeBackToTun(packet, rwResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, DnsReason.DNS_REWRITE, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            return
        }

        if (config.splitHorizonEnabled &&
            config.splitHorizonDnsIp.isNotBlank() &&
            config.splitHorizonDomains.any { suffix -> normDomain == suffix || normDomain.endsWith(".$suffix") }
        ) {
            val localPreset = UpstreamPreset("split_horizon", "Local LAN DNS", "LAN DNS", DnsProtocol.UDP, config.splitHorizonDnsIp, port = 53)
            val resp = upstreamResolver?.resolve(packet.dnsPayload, localPreset) ?: DnsCodec.buildServFail(packet.dnsPayload)
            writeBackToTun(packet, resp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, DnsReason.SPLIT_HORIZON, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            return
        }

        val isLightApp = isSafeMode || (appPkg.isNotBlank() && appPkg in config.lightPackages)
        val decision = if (isLightApp) {
            val lightDec = app.domainEngine.evaluateLight(query.domain)
            if (isSafeMode && lightDec.action == DnsAction.ALLOWED) {
                val fullDec = app.domainEngine.evaluate(query.domain)
                if (fullDec.action == DnsAction.BLOCKED) app.activityLog.recordSafeModePassed(query.domain)
            }
            lightDec
        } else {
            app.domainEngine.evaluate(query.domain)
        }

        if (decision.action == DnsAction.BLOCKED) {
            val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
            writeBackToTun(packet, blockedResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, decision.reason, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            updateNotification(force = false)
            refreshTileAndWidget(force = false)
            return
        }

        val explicitlyAllowed = decision.reason == DnsReason.USER_WHITELIST || decision.reason == DnsReason.TEMP_ALLOW

        if (config.blockAaaaEnabled && !explicitlyAllowed && query.qtype == 28) {
            val nodataResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, BlockMode.ZERO_IP)
            writeBackToTun(packet, nodataResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, DnsReason.AAAA_BLOCK, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            return
        }

        if (config.blockHttpsSvcb && !isLightApp && !explicitlyAllowed && (query.qtype == 65 || query.qtype == 64)) {
            val nodataResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, BlockMode.ZERO_IP)
            writeBackToTun(packet, nodataResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, DnsReason.HTTPS_SVCB_BLOCK, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
            return
        }

        if (!isLightApp && !explicitlyAllowed) {
            val safeRewrite = app.domainEngine.lookupSafeSearchRewrite(query.domain)
            if (safeRewrite != null) {
                val ssResp = DnsCodec.buildRewriteResponse(query, packet.dnsPayload, safeRewrite.second)
                writeBackToTun(packet, ssResp, activePfd)
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, DnsReason.SAFESEARCH, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
                return
            }
        }

        val hasCustomAppDns = appPkg.isNotBlank() && config.appCustomDnsMap.containsKey(appPkg)
        val cacheHit = if (!hasCustomAppDns) app.dnsCache.getWithSwr(query.domain, query.qtype, query.txId, config.swrCacheEnabled) else null
        if (cacheHit != null) {
            writeBackToTun(packet, cacheHit.responseBytes, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            val logReason = when {
                explicitlyAllowed -> decision.reason
                cacheHit.isStale -> DnsReason.CACHE_STALE
                else -> DnsReason.CACHE
            }
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, logReason, elapsedMs, true, appPkg, appLabel, isScreenOff, isWatchlisted)

            if (cacheHit.shouldRevalidate) {
                val payloadCopy = packet.dnsPayload.copyOf()
                val domainCopy = query.domain
                val qtypeCopy = query.qtype
                val pool = workerPool
                try {
                    pool?.execute {
                        try {
                            val cfgNow = app.configStore.current
                            val primary = UpstreamPresets.resolve(cfgNow)
                            val fallback = UpstreamPresets.resolveFallback(cfgNow)
                            val refreshed = upstreamResolver?.resolveWithFallback(payloadCopy, primary, fallback)
                            if (refreshed != null) app.dnsCache.put(domainCopy, qtypeCopy, refreshed.response)
                        } catch (_: Exception) {
                        } finally {
                            app.dnsCache.markRefreshComplete(domainCopy, qtypeCopy)
                        }
                    }
                } catch (_: Exception) {
                    app.dnsCache.markRefreshComplete(domainCopy, qtypeCopy)
                }
            }
            return
        }

        val primary = resolvePrimaryForApp(config)
        val fallback = UpstreamPresets.resolveFallback(config)
        val resolution = upstreamResolver?.resolveWithFallback(packet.dnsPayload, primary, fallback)
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        if (resolution != null) {
            val upstreamResp = resolution.response
            if (config.dnsRebindingProtection && !explicitlyAllowed && DnsCodec.containsPrivateOrLoopbackIp(upstreamResp)) {
                val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
                writeBackToTun(packet, blockedResp, activePfd)
                app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, DnsReason.REBIND_BLOCK, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
                updateNotification(force = false)
                refreshTileAndWidget(force = false)
                return
            }

            if (config.cnameCloakingEnabled && !isLightApp && !explicitlyAllowed) {
                val cnames = DnsCodec.extractCnameTargets(upstreamResp)
                if (cnames.any { cname -> app.domainEngine.evaluate(cname).action == DnsAction.BLOCKED }) {
                    val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
                    writeBackToTun(packet, blockedResp, activePfd)
                    app.activityLog.record(query.domain, query.qtypeName, DnsAction.BLOCKED, DnsReason.CNAME_CLOAK, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
                    updateNotification(force = false)
                    refreshTileAndWidget(force = false)
                    return
                }
            }

            if (!hasCustomAppDns) app.dnsCache.put(query.domain, query.qtype, upstreamResp)
            writeBackToTun(packet, upstreamResp, activePfd)
            val allowReason = if (resolution.usedFallback) DnsReason.FALLBACK_DNS else decision.reason
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, allowReason, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
        } else {
            val servFail = DnsCodec.buildServFail(packet.dnsPayload)
            writeBackToTun(packet, servFail, activePfd)
            app.activityLog.record(query.domain, query.qtypeName, DnsAction.ALLOWED, DnsReason.UPSTREAM_ERROR, elapsedMs, false, appPkg, appLabel, isScreenOff, isWatchlisted)
        }
    }

    private fun resolvePacketOwnerApp(packet: ParsedUdpDnsPacket): Pair<String, String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Pair("", "")
        val cm = connectivityManager ?: return Pair("", "")
        return try {
            val local = InetSocketAddress(InetAddress.getByAddress(packet.srcIp), packet.srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(packet.dstIp), packet.dstPort)
            val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, remote)
            if (uid > 0) app.resolveUidToApp(uid) else Pair("", "")
        } catch (_: Throwable) {
            Pair("", "")
        }
    }

    private fun forwardRawUpstream(packet: ParsedUdpDnsPacket, activePfd: ParcelFileDescriptor) {
        val config = app.configStore.current
        val primary = UpstreamPresets.resolve(config)
        val fallback = UpstreamPresets.resolveFallback(config)
        val resp = upstreamResolver?.resolveWithFallback(packet.dnsPayload, primary, fallback)?.response ?: return
        writeBackToTun(packet, resp, activePfd)
    }

    private fun writeBackToTun(
        request: ParsedUdpDnsPacket,
        dnsResponse: ByteArray,
        activePfd: ParcelFileDescriptor
    ) {
        val ipPacket = IpPacketCodec.buildUdpResponse(request, dnsResponse)
        synchronized(tunWriteLock) {
            if (vpnInterface !== activePfd) return
            try {
                tunOutputStream?.write(ipPacket)
            } catch (_: Exception) {
            }
        }
    }

    private fun stopVpnInternal(userInitiated: Boolean) {
        mainHandler.removeCallbacks(resumeRunnable)
        mainHandler.removeCallbacks(safeModeEndRunnable)
        pauseUntilMs = 0L
        safeModeUntilMs = 0L
        closeTunnelResources()
        if (userInitiated) {
            app.configStore.update { it.copy(userDesiredActive = false, sessionStartedAtMs = 0L) }
        }
        app.activityLog.persistStatsAsync()
        RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
        if (userInitiated) {
            val autoMin = app.configStore.current.unprotectedAutoProtectMin
            if (autoMin > 0) app.scheduleUnprotectedAutoProtect(autoMin)
        }
        refreshTileAndWidget(force = true)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTunnelResources() {
        running.set(false)
        upstreamResolver?.close()
        upstreamResolver = null

        val pool = workerPool
        workerPool = null
        pool?.shutdownNow()

        val pfd = vpnInterface
        vpnInterface = null
        synchronized(tunWriteLock) {
            try {
                tunOutputStream?.close()
            } catch (_: Exception) {
            }
            tunOutputStream = null
        }
        try {
            pfd?.close()
        } catch (_: Exception) {
        }
        readerThread?.interrupt()
        readerThread = null
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        val cfg = app.configStore.current
        if (cfg.alwaysOnEnabled && cfg.userDesiredActive) {
            VpnWatchdogScheduler.scheduleImmediateRecovery(this, delayMs = 1000L, reason = "task_removed")
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        // Another VPN or OS VPN disconnect revoked our tunnel; respect revocation without fighting another VPN
        stopVpnInternal(userInitiated = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkMonitor()
        mainHandler.removeCallbacks(resumeRunnable)
        val cfg = app.configStore.current
        val shouldRecover = cfg.alwaysOnEnabled && cfg.userDesiredActive
        closeTunnelResources()
        app.activityLog.persistStatsAsync()
        RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
        refreshTileAndWidget(force = true)
        if (shouldRecover) {
            VpnWatchdogScheduler.scheduleImmediateRecovery(this, delayMs = 1500L, reason = "service_destroyed")
        }
        super.onDestroy()
    }

    private fun registerNetworkMonitor() {
        try {
            val cm = connectivityManager ?: return
            val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                    override fun onAvailable(network: Network) = handleNetworkChange(network, null)
                    override fun onLost(network: Network) = handleNetworkLost()
                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                        handleNetworkChange(network, caps)
                    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                        RuntimeState.refreshSystemNetworkFlags(this@NullShieldVpnService)
                    }
                }
            } else {
                object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) = handleNetworkChange(network, null)
                    override fun onLost(network: Network) = handleNetworkLost()
                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                        handleNetworkChange(network, caps)
                    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                        RuntimeState.refreshSystemNetworkFlags(this@NullShieldVpnService)
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun handleNetworkChange(network: Network, caps: NetworkCapabilities?) {
        val handle = network.networkHandle
        if (lastNetworkHandle != -1L && lastNetworkHandle != handle) {
            upstreamResolver?.resetConnections()
        }
        lastNetworkHandle = handle
        RuntimeState.refreshSystemNetworkFlags(this, caps)
        applyAutoNetworkProfileIfNeeded()
        updateNotification(force = false)
    }

    private fun applyAutoNetworkProfileIfNeeded() {
        val cfg = app.configStore.current
        if (!cfg.networkProfileAutoEnabled) return
        val target = when (RuntimeState.current.networkTransport) {
            NetworkTransportType.WIFI -> cfg.wifiProfile
            NetworkTransportType.CELLULAR -> cfg.mobileProfile
            NetworkTransportType.UNKNOWN -> return
        }
        if (cfg.profile != target) {
            app.configStore.applyProfile(target)
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = false)
            }
        }
    }

    private fun handleNetworkLost() {
        upstreamResolver?.resetConnections()
        RuntimeState.refreshSystemNetworkFlags(this)
        updateNotification(force = false)
    }

    private fun unregisterNetworkMonitor() {
        try {
            val cb = networkCallback ?: return
            connectivityManager?.unregisterNetworkCallback(cb)
            networkCallback = null
        } catch (_: Exception) {
        }
    }

    private fun updateNotification(force: Boolean) {
        val showStatus = app.configStore.current.showNotificationStatus
        if (!force && !showStatus) return
        val now = System.currentTimeMillis()
        if (!force && now - lastNotifUpdateMs < 10_000L) return
        lastNotifUpdateMs = now
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIF_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        val cfg = app.configStore.current
        if (!cfg.showNotificationStatus) {
            return NotificationCompat.Builder(this, NullShieldApp.CHANNEL_VPN_STATUS_MIN)
                .setSmallIcon(R.drawable.ic_notif_transparent)
                .setContentTitle("")
                .setContentText("")
                .setOngoing(true)
                .setSilent(true)
                .setShowWhen(false)
                .setLocalOnly(true)
                .setPriority(NotificationCompat.PRIORITY_MIN)
                .setVisibility(NotificationCompat.VISIBILITY_SECRET)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_DEFERRED)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .build()
        }

        val blocked = app.activityLog.getBlockedToday()
        val runtime = RuntimeState.current
        val nowMs = System.currentTimeMillis()
        val isPaused = pauseUntilMs > nowMs
        val isSafeMode = safeModeUntilMs > nowMs

        val title = when {
            runtime.captivePortalDetected && cfg.autoPauseCaptivePortal -> "NullShield · Captive Portal Bypass"
            runtime.trustedWifiBypass && cfg.trustedWifiEnabled -> "NullShield · Trusted Wi-Fi (${runtime.currentWifiSsid})"
            isPaused -> "NullShield · Paused (Auto-resumes)"
            isSafeMode -> "NullShield · Safe Mode (Light)"
            cfg.alwaysOnEnabled -> "NullShield · Always-On Protected"
            else -> "NullShield · Protected"
        }

        val text = when {
            isPaused -> "Pass-through active · Tap Resume anytime"
            isSafeMode -> "Temporarily downgraded to Light · $blocked blocked today"
            else -> "$blocked blocked today"
        }

        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = NotificationCompat.Builder(this, NullShieldApp.CHANNEL_VPN_STATUS_VISIBLE)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)

        if (isPaused) {
            builder.setShowWhen(true).setWhen(pauseUntilMs).setUsesChronometer(true).setChronometerCountDown(true)
            val resumePi = PendingIntent.getService(this, 1, Intent(this, NullShieldVpnService::class.java).setAction(ACTION_RESUME), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val plus5Pi = PendingIntent.getService(this, 4, Intent(this, NullShieldVpnService::class.java).setAction(ACTION_EXTEND_PAUSE).putExtra(EXTRA_PAUSE_MINUTES, 5), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            builder.addAction(0, "Resume", resumePi)
            builder.addAction(0, "+5m", plus5Pi)
        } else if (isSafeMode) {
            builder.setShowWhen(true).setWhen(safeModeUntilMs).setUsesChronometer(true).setChronometerCountDown(true)
            val exitSafePi = PendingIntent.getService(this, 5, Intent(this, NullShieldVpnService::class.java).setAction(ACTION_EXIT_SAFE_MODE), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            builder.addAction(0, "Full Protection", exitSafePi)
        } else {
            builder.setShowWhen(false)
            val pausePi = PendingIntent.getService(this, 2, Intent(this, NullShieldVpnService::class.java).setAction(ACTION_PAUSE).putExtra(EXTRA_PAUSE_MINUTES, 15), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            builder.addAction(0, "Pause 15m", pausePi)
        }

        val stopPi = PendingIntent.getService(this, 3, Intent(this, NullShieldVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        builder.addAction(0, "Stop", stopPi)

        return builder.build()
    }

    private fun refreshTileAndWidget(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastWidgetUpdateMs < 15_000L) return
        lastWidgetUpdateMs = now
        try {
            TileService.requestListeningState(this, ComponentName(this, NullShieldTileService::class.java))
            TileService.requestListeningState(this, ComponentName(this, PauseTileService::class.java))
        } catch (_: Exception) {
        }
        try {
            NullShieldWidgetProvider.refreshAll(this)
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val VPN_IPV4_ADDRESS = "10.215.173.1"
        private const val VPN_IPV4_DNS = "10.215.173.2"
        private const val VPN_IPV6_ADDRESS = "fd00:1111:2222::1"
        private const val VPN_IPV6_DNS = "fd00:1111:2222::2"

        private const val NOTIF_ID = 1001

        const val ACTION_START = "com.nullshield.dns.ACTION_START"
        const val ACTION_STOP = "com.nullshield.dns.ACTION_STOP"
        const val ACTION_RELOAD = "com.nullshield.dns.ACTION_RELOAD"
        const val ACTION_PAUSE = "com.nullshield.dns.ACTION_PAUSE"
        const val ACTION_EXTEND_PAUSE = "com.nullshield.dns.ACTION_EXTEND_PAUSE"
        const val ACTION_RESUME = "com.nullshield.dns.ACTION_RESUME"
        const val ACTION_SAFE_MODE = "com.nullshield.dns.ACTION_SAFE_MODE"
        const val ACTION_EXIT_SAFE_MODE = "com.nullshield.dns.ACTION_EXIT_SAFE_MODE"
        const val ACTION_REFRESH_NOTIFICATION = "com.nullshield.dns.ACTION_REFRESH_NOTIFICATION"
        const val EXTRA_PAUSE_MINUTES = "extra_pause_minutes"
        const val EXTRA_IS_RECOVERY = "extra_is_recovery"

        fun start(context: Context, isRecovery: Boolean = false) {
            val intent = Intent(context, NullShieldVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_IS_RECOVERY, isRecovery)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun reload(context: Context) {
            if (RuntimeState.current.vpnStatus != VpnStatus.INACTIVE) {
                val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_RELOAD)
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun refreshNotification(context: Context) {
            if (RuntimeState.current.vpnStatus != VpnStatus.INACTIVE) {
                val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_REFRESH_NOTIFICATION)
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun pause(context: Context, minutes: Int) {
            val intent = Intent(context, NullShieldVpnService::class.java)
                .setAction(ACTION_PAUSE)
                .putExtra(EXTRA_PAUSE_MINUTES, minutes)
            ContextCompat.startForegroundService(context, intent)
        }

        fun resume(context: Context) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_RESUME)
            ContextCompat.startForegroundService(context, intent)
        }

        fun extendPause(context: Context, addMinutes: Int) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_EXTEND_PAUSE).putExtra(EXTRA_PAUSE_MINUTES, addMinutes)
            ContextCompat.startForegroundService(context, intent)
        }

        fun startSafeMode(context: Context, minutes: Int = 10) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_SAFE_MODE).putExtra(EXTRA_PAUSE_MINUTES, minutes)
            ContextCompat.startForegroundService(context, intent)
        }

        fun exitSafeMode(context: Context) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_EXIT_SAFE_MODE)
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
