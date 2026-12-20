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
        registerNetworkMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnInternal()
                return START_NOT_STICKY
            }
            ACTION_PAUSE -> {
                val mins = intent.getIntExtra(EXTRA_PAUSE_MINUTES, 15).coerceIn(1, 240)
                if (running.get()) {
                    val until = System.currentTimeMillis() + mins * 60_000L
                    pauseUntilMs = until
                    mainHandler.removeCallbacks(resumeRunnable)
                    mainHandler.postDelayed(resumeRunnable, mins * 60_000L)
                    RuntimeState.setVpnStatus(VpnStatus.PAUSED, until)
                    app.activityLog.persistStatsAsync()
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
            ACTION_RELOAD -> {
                if (running.get()) {
                    startOrRestartTunnel()
                }
                return START_STICKY
            }
            else -> {
                startOrRestartTunnel()
                return START_STICKY
            }
        }
    }

    private fun startOrRestartTunnel() {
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
        if (pauseUntilMs > now) {
            RuntimeState.setVpnStatus(VpnStatus.PAUSED, pauseUntilMs)
        } else {
            pauseUntilMs = 0L
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L)
        }

        RuntimeState.refreshSystemNetworkFlags(this)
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
        val isPaused = pauseUntilMs > System.currentTimeMillis()
        val isCaptiveBypass = config.autoPauseCaptivePortal && runtime.captivePortalDetected
        val isTrustedWifiBypass = config.trustedWifiEnabled && runtime.trustedWifiBypass

        // 1. Pass-through modes (Paused, Captive Portal, Trusted Wi-Fi)
        if (isPaused || isCaptiveBypass || isTrustedWifiBypass) {
            val primary = UpstreamPresets.resolve(config)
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
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = reason,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
            return
        }

        // 1b. Per-App DNS Kill-Switch (Block All DNS for selected apps, Android 10+)
        if (appPkg.isNotBlank() && appPkg in config.blockedPackages) {
            val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
            writeBackToTun(packet, blockedResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.BLOCKED,
                reason = DnsReason.APP_BLOCKED,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
            updateNotification(force = false)
            refreshTileAndWidget(force = false)
            return
        }

        // 2. Local DNS Rewrites (domain -> custom LAN/IPv4/IPv6 IP)
        val rewrite = app.domainEngine.lookupRewrite(query.domain)
        if (rewrite != null) {
            val rwResp = DnsCodec.buildRewriteResponse(query, packet.dnsPayload, rewrite.targetIp)
            writeBackToTun(packet, rwResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = DnsReason.DNS_REWRITE,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
            return
        }

        // 3. Domain Filtering (Temp Allow -> Whitelist -> Blacklist -> Anti-DoH -> Quick Block -> Schedule -> External DB)
        val decision = app.domainEngine.evaluate(query.domain)
        if (decision.action == DnsAction.BLOCKED) {
            val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
            writeBackToTun(packet, blockedResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.BLOCKED,
                reason = decision.reason,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
            updateNotification(force = false)
            refreshTileAndWidget(force = false)
            return
        }

        val explicitlyAllowed = decision.reason == DnsReason.USER_WHITELIST || decision.reason == DnsReason.TEMP_ALLOW

        // 3b. Block HTTPS (65) / SVCB (64) records with instant NOERROR NODATA + SOA
        if (config.blockHttpsSvcb && !explicitlyAllowed && (query.qtype == 65 || query.qtype == 64)) {
            val nodataResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, BlockMode.ZERO_IP)
            writeBackToTun(packet, nodataResp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.BLOCKED,
                reason = DnsReason.HTTPS_SVCB_BLOCK,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
            return
        }

        // 3c. SafeSearch & YouTube Restricted Mode (DNS-level rewrite)
        if (!explicitlyAllowed) {
            val safeRewrite = app.domainEngine.lookupSafeSearchRewrite(query.domain)
            if (safeRewrite != null) {
                val ssResp = DnsCodec.buildRewriteResponse(query, packet.dnsPayload, safeRewrite.second)
                writeBackToTun(packet, ssResp, activePfd)
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                app.activityLog.record(
                    domain = query.domain,
                    queryType = query.qtypeName,
                    action = DnsAction.ALLOWED,
                    reason = DnsReason.SAFESEARCH,
                    latencyMs = elapsedMs,
                    fromCache = false,
                    appPackage = appPkg,
                    appLabel = appLabel
                )
                return
            }
        }

        // 4. Local TTL-aware LRU DNS Cache (with Stale-While-Revalidate support)
        val cacheHit = app.dnsCache.getWithSwr(query.domain, query.qtype, query.txId, config.swrCacheEnabled)
        if (cacheHit != null) {
            writeBackToTun(packet, cacheHit.responseBytes, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            val logReason = when {
                explicitlyAllowed -> decision.reason
                cacheHit.isStale -> DnsReason.CACHE_STALE
                else -> DnsReason.CACHE
            }
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = logReason,
                latencyMs = elapsedMs,
                fromCache = true,
                appPackage = appPkg,
                appLabel = appLabel
            )

            // Silent background revalidation when serving a stale SWR entry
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
                            if (refreshed != null) {
                                app.dnsCache.put(domainCopy, qtypeCopy, refreshed.response)
                            }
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

        // 5. Forward to Primary Upstream (with automatic Fallback DNS if primary fails)
        val primary = UpstreamPresets.resolve(config)
        val fallback = UpstreamPresets.resolveFallback(config)
        val resolution = upstreamResolver?.resolveWithFallback(packet.dnsPayload, primary, fallback)
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        if (resolution != null) {
            val upstreamResp = resolution.response

            // 6. CNAME Cloaking Protection
            if (config.cnameCloakingEnabled && !explicitlyAllowed) {
                val cnames = DnsCodec.extractCnameTargets(upstreamResp)
                val cloaked = cnames.any { cname ->
                    app.domainEngine.evaluate(cname).action == DnsAction.BLOCKED
                }
                if (cloaked) {
                    val blockedResp = DnsCodec.buildBlockedResponse(query, packet.dnsPayload, config.blockMode)
                    writeBackToTun(packet, blockedResp, activePfd)
                    app.activityLog.record(
                        domain = query.domain,
                        queryType = query.qtypeName,
                        action = DnsAction.BLOCKED,
                        reason = DnsReason.CNAME_CLOAK,
                        latencyMs = elapsedMs,
                        fromCache = false,
                        appPackage = appPkg,
                        appLabel = appLabel
                    )
                    updateNotification(force = false)
                    refreshTileAndWidget(force = false)
                    return
                }
            }

            app.dnsCache.put(query.domain, query.qtype, upstreamResp)
            writeBackToTun(packet, upstreamResp, activePfd)
            val allowReason = if (resolution.usedFallback) DnsReason.FALLBACK_DNS else decision.reason
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = allowReason,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
        } else {
            val servFail = DnsCodec.buildServFail(packet.dnsPayload)
            writeBackToTun(packet, servFail, activePfd)
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = DnsReason.UPSTREAM_ERROR,
                latencyMs = elapsedMs,
                fromCache = false,
                appPackage = appPkg,
                appLabel = appLabel
            )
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

    private fun stopVpnInternal() {
        mainHandler.removeCallbacks(resumeRunnable)
        pauseUntilMs = 0L
        closeTunnelResources()
        app.activityLog.persistStatsAsync()
        RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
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

    override fun onRevoke() {
        stopVpnInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkMonitor()
        mainHandler.removeCallbacks(resumeRunnable)
        closeTunnelResources()
        app.activityLog.persistStatsAsync()
        RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L)
        refreshTileAndWidget(force = true)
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
        updateNotification(force = false)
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
        val now = System.currentTimeMillis()
        if (!force && now - lastNotifUpdateMs < 10_000L) return
        lastNotifUpdateMs = now
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIF_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        val blocked = app.activityLog.getBlockedToday()
        val runtime = RuntimeState.current
        val isPaused = pauseUntilMs > System.currentTimeMillis()

        val title = when {
            runtime.captivePortalDetected && app.configStore.current.autoPauseCaptivePortal ->
                "NullShield · Captive Portal Bypass"
            runtime.trustedWifiBypass && app.configStore.current.trustedWifiEnabled ->
                "NullShield · Trusted Wi-Fi (${runtime.currentWifiSsid})"
            isPaused -> {
                val minsLeft = ((pauseUntilMs - System.currentTimeMillis()) / 60_000L) + 1
                "NullShield · Paused (${minsLeft}m left)"
            }
            else -> "NullShield · Protected"
        }

        val text = "$blocked blocked today"

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = NotificationCompat.Builder(this, NullShieldApp.CHANNEL_VPN_STATUS)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_DEFERRED)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)

        if (isPaused) {
            val resumePi = PendingIntent.getService(
                this,
                1,
                Intent(this, NullShieldVpnService::class.java).setAction(ACTION_RESUME),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            builder.addAction(0, "Resume", resumePi)
        } else {
            val pausePi = PendingIntent.getService(
                this,
                2,
                Intent(this, NullShieldVpnService::class.java)
                    .setAction(ACTION_PAUSE)
                    .putExtra(EXTRA_PAUSE_MINUTES, 15),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            builder.addAction(0, "Pause 15m", pausePi)
        }

        val stopPi = PendingIntent.getService(
            this,
            3,
            Intent(this, NullShieldVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        builder.addAction(0, "Stop", stopPi)

        return builder.build()
    }

    private fun refreshTileAndWidget(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastWidgetUpdateMs < 15_000L) return
        lastWidgetUpdateMs = now
        try {
            TileService.requestListeningState(this, ComponentName(this, NullShieldTileService::class.java))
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
        const val ACTION_RESUME = "com.nullshield.dns.ACTION_RESUME"
        const val EXTRA_PAUSE_MINUTES = "extra_pause_minutes"

        fun start(context: Context) {
            val intent = Intent(context, NullShieldVpnService::class.java).setAction(ACTION_START)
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
    }
}
