package com.nullshield.dns

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import com.nullshield.dns.data.ActivityLogBuffer
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.engine.DnsCache
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.sync.ListSyncManager
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.vpn.VpnWatchdogScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

class NullShieldApp : Application() {

    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    lateinit var configStore: ConfigStore
        private set
    lateinit var domainEngine: DomainEngine
        private set
    lateinit var dnsCache: DnsCache
        private set
    lateinit var activityLog: ActivityLogBuffer
        private set
    lateinit var listSyncManager: ListSyncManager
        private set

    private val uidAppCache = ConcurrentHashMap<Int, Pair<String, String>>()

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()

        configStore = ConfigStore(this)
        domainEngine = DomainEngine(this)
        dnsCache = DnsCache(maxEntries = 2048)
        activityLog = ActivityLogBuffer(this, capacity = 500)
        listSyncManager = ListSyncManager(this, configStore, domainEngine, dnsCache)

        installCrashLogger()
        domainEngine.updateUserRules(configStore.current)

        appScope.launch(Dispatchers.IO) {
            val loadedCount = domainEngine.loadDatabaseFromDisk()
            if (loadedCount > 0) {
                if (loadedCount != configStore.current.compiledRuleCount) {
                    configStore.update { it.copy(compiledRuleCount = loadedCount) }
                }
            } else {
                listSyncManager.syncAll(forceRecompile = true)
            }
            val lightLoaded = domainEngine.loadLightDatabaseFromDisk()
            if (lightLoaded > 0) {
                if (lightLoaded != configStore.current.lightCompiledRuleCount) {
                    configStore.update { it.copy(lightCompiledRuleCount = lightLoaded) }
                }
            } else if (configStore.current.lightPackages.isNotEmpty()) {
                listSyncManager.syncLightDatabase(forceDownload = true)
            }
        }

        appScope.launch {
            var prevWhitelist = configStore.current.userWhitelist
            var prevBlacklist = configStore.current.userBlacklist
            var prevQuickBlock = configStore.current.quickBlockIds
            var prevRewrites = configStore.current.dnsRewrites
            var prevBlockMode = configStore.current.blockMode
            var prevUpstream = configStore.current.upstreamId
            var prevFallback = configStore.current.fallbackUpstreamId
            var prevCname = configStore.current.cnameCloakingEnabled
            var prevAntiDoh = configStore.current.antiDohBypassEnabled
            var prevCustomDns = configStore.current.customDnsProfiles
            var prevSafeSearch = configStore.current.safeSearchEnabled
            var prevYtRestrict = configStore.current.youtubeRestrictedEnabled
            var prevHttpsSvcb = configStore.current.blockHttpsSvcb
            var prevSchedEnabled = configStore.current.scheduleEnabled
            var prevSchedServices = configStore.current.scheduleServiceIds
            var prevBlockedTlds = configStore.current.blockedTlds
            var lastBackupFingerprint = computeBackupFingerprint(configStore.current)

            configStore.config.collectLatest { cfg ->
                domainEngine.updateUserRules(cfg)
                if (cfg.userWhitelist != prevWhitelist ||
                    cfg.userBlacklist != prevBlacklist ||
                    cfg.quickBlockIds != prevQuickBlock ||
                    cfg.dnsRewrites != prevRewrites ||
                    cfg.blockMode != prevBlockMode ||
                    cfg.upstreamId != prevUpstream ||
                    cfg.fallbackUpstreamId != prevFallback ||
                    cfg.cnameCloakingEnabled != prevCname ||
                    cfg.antiDohBypassEnabled != prevAntiDoh ||
                    cfg.customDnsProfiles != prevCustomDns ||
                    cfg.safeSearchEnabled != prevSafeSearch ||
                    cfg.youtubeRestrictedEnabled != prevYtRestrict ||
                    cfg.blockHttpsSvcb != prevHttpsSvcb ||
                    cfg.scheduleEnabled != prevSchedEnabled ||
                    cfg.scheduleServiceIds != prevSchedServices ||
                    cfg.blockedTlds != prevBlockedTlds
                ) {
                    dnsCache.clear()
                    prevWhitelist = cfg.userWhitelist
                    prevBlacklist = cfg.userBlacklist
                    prevQuickBlock = cfg.quickBlockIds
                    prevRewrites = cfg.dnsRewrites
                    prevBlockMode = cfg.blockMode
                    prevUpstream = cfg.upstreamId
                    prevFallback = cfg.fallbackUpstreamId
                    prevCname = cfg.cnameCloakingEnabled
                    prevAntiDoh = cfg.antiDohBypassEnabled
                    prevCustomDns = cfg.customDnsProfiles
                    prevSafeSearch = cfg.safeSearchEnabled
                    prevYtRestrict = cfg.youtubeRestrictedEnabled
                    prevHttpsSvcb = cfg.blockHttpsSvcb
                    prevSchedEnabled = cfg.scheduleEnabled
                    prevSchedServices = cfg.scheduleServiceIds
                    prevBlockedTlds = cfg.blockedTlds
                }

                val fp = computeBackupFingerprint(cfg)
                if (cfg.autoBackupEnabled && cfg.autoBackupUri.isNotBlank() && fp != lastBackupFingerprint) {
                    lastBackupFingerprint = fp
                    delay(1200L)
                    runAutoBackupNow()
                }
            }
        }

        SyncScheduler.scheduleDaily(this, configStore.current.syncWifiOnly)
        VpnWatchdogScheduler.ensureScheduled(this)
    }

    fun resolveUidToApp(uid: Int): Pair<String, String> {
        if (uid <= 0) return Pair("", "")
        uidAppCache[uid]?.let { return it }
        val resolved = try {
            val pm = packageManager
            val pkgs = pm.getPackagesForUid(uid)
            val pkg = pkgs?.firstOrNull().orEmpty()
            if (pkg.isBlank()) {
                if (uid == 1000) Pair("android", "Android System") else Pair("", "")
            } else {
                val appInfo = pm.getApplicationInfo(pkg, 0)
                val label = pm.getApplicationLabel(appInfo).toString().ifBlank { pkg }
                Pair(pkg, label)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            Pair("", "")
        } catch (_: Exception) {
            Pair("", "")
        }
        if (uidAppCache.size > 512) uidAppCache.clear()
        uidAppCache[uid] = resolved
        return resolved
    }

    fun runAutoBackupNow(): Boolean {
        val cfg = configStore.current
        if (cfg.autoBackupUri.isBlank()) return false
        return try {
            val uri = Uri.parse(cfg.autoBackupUri)
            val json = configStore.exportJson()
            contentResolver.openOutputStream(uri, "wt")?.use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
                out.flush()
            } ?: return false
            configStore.update { it.copy(lastAutoBackupMs = System.currentTimeMillis()) }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun computeBackupFingerprint(cfg: com.nullshield.dns.data.AppConfig): Int {
        return listOf(
            cfg.profile, cfg.themeId, cfg.powerButtonStyleId, cfg.powerButtonSpeed, cfg.powerButtonIcon,
            cfg.upstreamId, cfg.fallbackUpstreamId, cfg.customDnsProfiles, cfg.blockMode,
            cfg.blockedTlds, cfg.userWhitelist, cfg.userBlacklist, cfg.dnsRewrites,
            cfg.quickBlockIds, cfg.excludedPackages, cfg.lightPackages, cfg.blockedPackages,
            cfg.trustedWifiEnabled, cfg.trustedWifiSsids, cfg.networkProfileAutoEnabled,
            cfg.wifiProfile, cfg.mobileProfile, cfg.scheduleEnabled, cfg.scheduleServiceIds
        ).hashCode()
    }

    fun getLastCrashFile(): File = File(filesDir, "last_crash.txt")

    private fun installCrashLogger() {
        val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val report = buildString {
                    appendLine("NullShield v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                    appendLine("Timestamp: $ts")
                    appendLine("Thread: ${thread.name}")
                    appendLine("---")
                    append(sw.toString())
                }
                getLastCrashFile().writeText(report, Charsets.UTF_8)

                // Always-On Crash Recovery: automatically schedule VPN revival in 1.5s unless intentionally stopped
                val cfg = configStore.current
                if (cfg.alwaysOnEnabled && cfg.userDesiredActive) {
                    VpnWatchdogScheduler.scheduleImmediateRecovery(this, delayMs = 1500L, reason = "crash")
                }
            } catch (_: Exception) {
            }
            defaultHandler?.uncaughtException(thread, throwable)
        }
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        runCatching { nm.deleteNotificationChannel(LEGACY_CHANNEL_VPN_STATUS) }

        val visibleChannel = NotificationChannel(
            CHANNEL_VPN_STATUS_VISIBLE,
            getString(R.string.notif_channel_status),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
            setSound(null, null)
        }
        nm.createNotificationChannel(visibleChannel)

        val minimalChannel = NotificationChannel(
            CHANNEL_VPN_STATUS_MIN,
            getString(R.string.notif_channel_silent),
            NotificationManager.IMPORTANCE_MIN
        ).apply {
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
            setSound(null, null)
            lockscreenVisibility = android.app.Notification.VISIBILITY_SECRET
        }
        nm.createNotificationChannel(minimalChannel)
    }

    companion object {
        private const val LEGACY_CHANNEL_VPN_STATUS = "nullshield_vpn_status"
        const val CHANNEL_VPN_STATUS_VISIBLE = "nullshield_vpn_status_visible"
        const val CHANNEL_VPN_STATUS_MIN = "nullshield_vpn_status_min"
    }
}
