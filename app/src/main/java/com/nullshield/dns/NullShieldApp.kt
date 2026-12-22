package com.nullshield.dns

import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.app.NotificationCompat
import androidx.core.os.LocaleListCompat
import com.nullshield.dns.data.ActivityLogBuffer
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.SiteAnalysisHistoryStore
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.engine.DnsCache
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.sync.ListSyncManager
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.ui.MainActivity
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import com.nullshield.dns.vpn.VpnWatchdogScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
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
    lateinit var siteHistoryStore: SiteAnalysisHistoryStore
        private set

    private val uidAppCache = ConcurrentHashMap<Int, Pair<String, String>>()
    private val watchlistAlertThrottle = ConcurrentHashMap<String, Long>()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val autoProtectRunnable = Runnable {
        if (RuntimeState.current.vpnStatus == VpnStatus.INACTIVE) {
            RuntimeState.setUnprotectedAutoProtectTimer(0L, 0L)
            if (VpnService.prepare(this) == null) {
                NullShieldVpnService.start(this, isRecovery = false)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()

        configStore = ConfigStore(this)
        configStore.pruneExpiredRules()
        domainEngine = DomainEngine(this)
        dnsCache = DnsCache(maxEntries = 2048)
        activityLog = ActivityLogBuffer(this, initialCapacity = configStore.current.logCapacity)
        listSyncManager = ListSyncManager(this, configStore, domainEngine, dnsCache)
        siteHistoryStore = SiteAnalysisHistoryStore(this)

        installCrashLogger()
        runCatching { applyAppLanguage(configStore.current.appLanguage) }
        domainEngine.updateUserRules(configStore.current)

        appScope.launch(Dispatchers.IO) {
            val loadedCount = domainEngine.loadDatabaseFromDisk()
            if (loadedCount > 0) {
                if (loadedCount != configStore.current.compiledRuleCount) {
                    configStore.update { it.copy(compiledRuleCount = loadedCount) }
                }
                listSyncManager.rebuildSourceBloomsFromCache()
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
            var prevEngineSig = computeEngineSignature(configStore.current)
            var prevLogCap = configStore.current.logCapacity
            var lastBackupFingerprint = computeBackupFingerprint(configStore.current)

            configStore.config.collectLatest { cfg ->
                domainEngine.updateUserRules(cfg)
                if (cfg.logCapacity != prevLogCap) {
                    prevLogCap = cfg.logCapacity
                    activityLog.setCapacity(cfg.logCapacity)
                }
                val engSig = computeEngineSignature(cfg)
                if (engSig != prevEngineSig) {
                    prevEngineSig = engSig
                    dnsCache.clear()
                }

                val fp = computeBackupFingerprint(cfg)
                if (cfg.autoBackupEnabled && cfg.autoBackupUri.isNotBlank() && fp != lastBackupFingerprint) {
                    lastBackupFingerprint = fp
                    delay(1200L)
                    runAutoBackupNow()
                }
            }
        }

        SyncScheduler.scheduleDaily(this, configStore.current.syncWifiOnly, configStore.current.autoSyncListsEnabled)
        SyncScheduler.scheduleAppAutoUpdate(this, configStore.current.autoUpdateAppEnabled, configStore.current.syncWifiOnly)
        VpnWatchdogScheduler.ensureScheduled(this)
    }

    fun scheduleUnprotectedAutoProtect(minutes: Int) {
        mainHandler.removeCallbacks(autoProtectRunnable)
        if (minutes <= 0) {
            RuntimeState.setUnprotectedAutoProtectTimer(0L, 0L)
            return
        }
        val now = System.currentTimeMillis()
        val until = now + minutes.coerceIn(1, 240) * 60_000L
        RuntimeState.setUnprotectedAutoProtectTimer(now, until)
        mainHandler.postDelayed(autoProtectRunnable, until - now)
    }

    fun cancelUnprotectedAutoProtect() {
        mainHandler.removeCallbacks(autoProtectRunnable)
        RuntimeState.setUnprotectedAutoProtectTimer(0L, 0L)
    }

    fun notifyWatchlistHit(title: String, detail: String, throttleKey: String) {
        val cfg = configStore.current
        if (!cfg.watchlistNotifyEnabled) return
        val now = System.currentTimeMillis()
        val prev = watchlistAlertThrottle[throttleKey] ?: 0L
        if (now - prev < 5 * 60_000L) return
        watchlistAlertThrottle[throttleKey] = now
        if (watchlistAlertThrottle.size > 128) watchlistAlertThrottle.clear()

        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val openPi = PendingIntent.getActivity(
                this,
                301,
                Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
                .setSmallIcon(R.drawable.ic_tile_shield)
                .setContentTitle(title)
                .setContentText(detail)
                .setContentIntent(openPi)
                .setAutoCancel(true)
                .setSilent(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            nm.notify(2000 + (throttleKey.hashCode() and 0xFF), notif)
        } catch (_: Exception) {
        }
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

    private fun computeEngineSignature(cfg: AppConfig): Int {
        return listOf(
            cfg.userWhitelist, cfg.userBlacklist, cfg.quickBlockIds, cfg.dnsRewrites,
            cfg.blockMode, cfg.upstreamId, cfg.fallbackUpstreamId, cfg.cnameCloakingEnabled,
            cfg.antiDohBypassEnabled, cfg.customDnsProfiles, cfg.safeSearchEnabled,
            cfg.youtubeRestrictedEnabled, cfg.blockHttpsSvcb, cfg.scheduleEnabled,
            cfg.scheduleServiceIds, cfg.blockedTlds, cfg.blockPunycodeEnabled,
            cfg.dnsRebindingProtection, cfg.dgaSensitivity, cfg.blockAaaaEnabled,
            cfg.appCustomDnsMap, cfg.splitHorizonEnabled, cfg.splitHorizonDomains,
            cfg.splitHorizonDnsIp, cfg.privacyPackIds
        ).hashCode()
    }

    private fun computeBackupFingerprint(cfg: AppConfig): Int {
        return listOf(
            cfg.profile, cfg.themeId, cfg.powerButtonStyleId, cfg.powerButtonSpeed, cfg.powerButtonIcon,
            cfg.upstreamId, cfg.fallbackUpstreamId, cfg.customDnsProfiles, cfg.blockMode,
            cfg.blockedTlds, cfg.userWhitelist, cfg.userBlacklist, cfg.dnsRewrites,
            cfg.quickBlockIds, cfg.excludedPackages, cfg.lightPackages, cfg.blockedPackages,
            cfg.trustedWifiEnabled, cfg.trustedWifiSsids, cfg.networkProfileAutoEnabled,
            cfg.wifiProfile, cfg.mobileProfile, cfg.scheduleEnabled, cfg.scheduleServiceIds,
            cfg.blockPunycodeEnabled, cfg.blockNrdEnabled, cfg.dnsRebindingProtection,
            cfg.dgaSensitivity, cfg.blockAaaaEnabled, cfg.appCustomDnsMap,
            cfg.splitHorizonEnabled, cfg.splitHorizonDomains, cfg.splitHorizonDnsIp,
            cfg.privacyPackIds, cfg.watchlistDomains, cfg.watchlistApps, cfg.savedProfiles,
            cfg.unprotectedAutoProtectMin, cfg.logCapacity, cfg.settingsSectionOrder, cfg.hiddenSettingsSections, cfg.collapsedSettingsSections, cfg.hiddenSettingsRows, cfg.settingsRowOrder
        ).hashCode()
    }

    fun applyAppLanguage(langCode: String) {
        runCatching {
            val tag = if (langCode == "hr") "hr" else "en"
            val desired = LocaleListCompat.forLanguageTags(tag)
            if (AppCompatDelegate.getApplicationLocales() != desired) {
                AppCompatDelegate.setApplicationLocales(desired)
            }
        }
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

        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_VPN_STATUS_VISIBLE, getString(R.string.notif_channel_status), NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false); enableLights(false); enableVibration(false); setSound(null, null)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_VPN_STATUS_MIN, getString(R.string.notif_channel_silent), NotificationManager.IMPORTANCE_MIN).apply {
                setShowBadge(false); enableLights(false); enableVibration(false); setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERTS, getString(R.string.notif_channel_alerts), NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false); enableLights(false); enableVibration(false); setSound(null, null)
            }
        )
    }

    companion object {
        private const val LEGACY_CHANNEL_VPN_STATUS = "nullshield_vpn_status"
        const val CHANNEL_VPN_STATUS_VISIBLE = "nullshield_vpn_status_visible"
        const val CHANNEL_VPN_STATUS_MIN = "nullshield_vpn_status_min"
        const val CHANNEL_ALERTS = "nullshield_alerts"
    }
}
