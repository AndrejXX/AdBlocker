package com.nullshield.dns

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import com.nullshield.dns.data.ActivityLogBuffer
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.engine.DnsCache
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.shizuku.ShizukuManager
import com.nullshield.dns.sync.ListSyncManager
import com.nullshield.dns.sync.SyncScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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
    lateinit var shizukuManager: ShizukuManager
        private set

    override fun onCreate() {
        super.onCreate()
        installCrashLogger()
        createNotificationChannels()

        configStore = ConfigStore(this)
        domainEngine = DomainEngine(this)
        dnsCache = DnsCache(maxEntries = 2048)
        activityLog = ActivityLogBuffer(capacity = 500)
        listSyncManager = ListSyncManager(this, configStore, domainEngine, dnsCache)
        shizukuManager = ShizukuManager(this, configStore)
        shizukuManager.init()

        domainEngine.updateUserRules(configStore.current)

        appScope.launch(Dispatchers.IO) {
            val loadedCount = domainEngine.loadDatabaseFromDisk()
            if (loadedCount != configStore.current.compiledRuleCount && loadedCount > 0) {
                configStore.update { it.copy(compiledRuleCount = loadedCount) }
            }
            shizukuManager.refreshExtendedSystemState()
        }

        appScope.launch {
            var prevWhitelist = configStore.current.userWhitelist
            var prevBlacklist = configStore.current.userBlacklist
            var prevBlockMode = configStore.current.blockMode
            var prevUpstream = configStore.current.upstreamId

            configStore.config.collectLatest { cfg ->
                domainEngine.updateUserRules(cfg)
                if (cfg.userWhitelist != prevWhitelist ||
                    cfg.userBlacklist != prevBlacklist ||
                    cfg.blockMode != prevBlockMode ||
                    cfg.upstreamId != prevUpstream
                ) {
                    dnsCache.clear()
                    prevWhitelist = cfg.userWhitelist
                    prevBlacklist = cfg.userBlacklist
                    prevBlockMode = cfg.blockMode
                    prevUpstream = cfg.upstreamId
                }
            }
        }

        SyncScheduler.scheduleDaily(this, configStore.current.syncWifiOnly)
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
            } catch (_: Exception) {
            }
            defaultHandler?.uncaughtException(thread, throwable)
        }
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val statusChannel = NotificationChannel(
            CHANNEL_VPN_STATUS,
            getString(R.string.notif_channel_status),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        nm.createNotificationChannel(statusChannel)
    }

    companion object {
        const val CHANNEL_VPN_STATUS = "nullshield_vpn_status"
    }
}
