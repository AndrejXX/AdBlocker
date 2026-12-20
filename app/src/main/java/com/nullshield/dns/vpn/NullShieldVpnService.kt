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
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.engine.DnsCodec
import com.nullshield.dns.engine.DnsUpstreamResolver
import com.nullshield.dns.engine.IpPacketCodec
import com.nullshield.dns.engine.ParsedUdpDnsPacket
import com.nullshield.dns.ui.MainActivity
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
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

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val resumeRunnable = Runnable {
        if (running.get()) {
            pauseUntilMs = 0L
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L, RoutingMode.LOCAL_VPN)
            updateNotification(force = true)
            requestTileRefresh()
        }
    }

    override fun onCreate() {
        super.onCreate()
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
                    RuntimeState.setVpnStatus(VpnStatus.PAUSED, until, RoutingMode.LOCAL_VPN)
                    updateNotification(force = true)
                    requestTileRefresh()
                }
                return START_STICKY
            }
            ACTION_RESUME -> {
                if (running.get()) {
                    mainHandler.removeCallbacks(resumeRunnable)
                    pauseUntilMs = 0L
                    RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L, RoutingMode.LOCAL_VPN)
                    updateNotification(force = true)
                    requestTileRefresh()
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
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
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

        // If Shizuku ADB is ready and Auto Private DNS is enabled, disable Android Private DNS automatically
        if (config.shizukuAutoPrivateDns && app.shizukuManager.refreshStatusSync().isReady) {
            app.appScope.launch {
                app.shizukuManager.disablePrivateDnsForVpn()
            }
        }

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
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
            stopSelf()
            return
        }

        vpnInterface = pfd
        tunOutputStream = FileOutputStream(pfd.fileDescriptor)
        upstreamResolver = DnsUpstreamResolver(protectDatagram = { sock -> protect(sock) })
        workerPool = Executors.newFixedThreadPool(16)
        running.set(true)

        val now = System.currentTimeMillis()
        if (pauseUntilMs > now) {
            RuntimeState.setVpnStatus(VpnStatus.PAUSED, pauseUntilMs, RoutingMode.LOCAL_VPN)
        } else {
            pauseUntilMs = 0L
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L, RoutingMode.LOCAL_VPN)
        }

        RuntimeState.refreshSystemNetworkFlags(this)
        updateNotification(force = true)
        requestTileRefresh()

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

        val config = app.configStore.current
        val runtime = RuntimeState.current
        val isPaused = pauseUntilMs > System.currentTimeMillis()
        val isCaptiveBypass = config.autoPauseCaptivePortal && runtime.captivePortalDetected

        if (isPaused || isCaptiveBypass) {
            val upstream = UpstreamPresets.resolve(config)
            val resp = upstreamResolver?.resolve(packet.dnsPayload, upstream)
                ?: DnsCodec.buildServFail(packet.dnsPayload)
            writeBackToTun(packet, resp, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = if (isCaptiveBypass) DnsReason.CAPTIVE_PORTAL else DnsReason.PAUSED,
                latencyMs = elapsedMs,
                fromCache = false
            )
            return
        }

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
                fromCache = false
            )
            updateNotification(force = false)
            return
        }

        val cached = app.dnsCache.get(query.domain, query.qtype, query.txId)
        if (cached != null) {
            writeBackToTun(packet, cached, activePfd)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = if (decision.reason == DnsReason.USER_WHITELIST) DnsReason.USER_WHITELIST else DnsReason.CACHE,
                latencyMs = elapsedMs,
                fromCache = true
            )
            return
        }

        val upstream = UpstreamPresets.resolve(config)
        val upstreamResp = upstreamResolver?.resolve(packet.dnsPayload, upstream)
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        if (upstreamResp != null) {
            app.dnsCache.put(query.domain, query.qtype, upstreamResp)
            writeBackToTun(packet, upstreamResp, activePfd)
            app.activityLog.record(
                domain = query.domain,
                queryType = query.qtypeName,
                action = DnsAction.ALLOWED,
                reason = decision.reason,
                latencyMs = elapsedMs,
                fromCache = false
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
                fromCache = false
            )
        }
    }

    private fun forwardRawUpstream(packet: ParsedUdpDnsPacket, activePfd: ParcelFileDescriptor) {
        val upstream = UpstreamPresets.resolve(app.configStore.current)
        val resp = upstreamResolver?.resolve(packet.dnsPayload, upstream) ?: return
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

        // Restore Android Private DNS if NullShield previously auto-disabled it via Shizuku
        val cfg = app.configStore.current
        if (cfg.shizukuAutoPrivateDns &&
            cfg.routingMode == RoutingMode.LOCAL_VPN &&
            cfg.savedPrivateDnsMode.isNotBlank()
        ) {
            app.appScope.launch {
                app.shizukuManager.restoreSavedPrivateDns()
            }
        }

        if (RuntimeState.current.activeRoutingMode == RoutingMode.LOCAL_VPN) {
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
        }
        requestTileRefresh()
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
        if (RuntimeState.current.activeRoutingMode == RoutingMode.LOCAL_VPN) {
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
        }
        requestTileRefresh()
        super.onDestroy()
    }

    private fun registerNetworkMonitor() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    RuntimeState.refreshSystemNetworkFlags(this@NullShieldVpnService)
                    updateNotification(force = false)
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    RuntimeState.refreshSystemNetworkFlags(this@NullShieldVpnService)
                    updateNotification(force = false)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    RuntimeState.refreshSystemNetworkFlags(this@NullShieldVpnService)
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkMonitor() {
        try {
            val cb = networkCallback ?: return
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            cm.unregisterNetworkCallback(cb)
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
            .setPriority(NotificationCompat.PRIORITY_LOW)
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

    private fun requestTileRefresh() {
        try {
            TileService.requestListeningState(this, ComponentName(this, NullShieldTileService::class.java))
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
            val rt = RuntimeState.current
            if (rt.vpnStatus != VpnStatus.INACTIVE && rt.activeRoutingMode == RoutingMode.LOCAL_VPN) {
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
