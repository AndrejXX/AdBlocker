package com.nullshield.dns.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.VpnStatus
import java.util.concurrent.TimeUnit

object VpnWatchdogScheduler {
    private const val WORK_NAME = "nullshield_always_on_watchdog"
    private const val PREFS_NAME = "nullshield_recovery_guard"
    private const val KEY_TIMESTAMPS = "recovery_ts"
    private const val MAX_RECOVERIES_PER_MINUTE = 5

    fun ensureScheduled(context: Context) {
        try {
            val req = PeriodicWorkRequestBuilder<VpnWatchdogWorker>(15, TimeUnit.MINUTES).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req
            )
        } catch (_: Exception) {
        }
    }

    /**
     * Schedules an immediate background VPN restart via AlarmManager after a crash or task removal,
     * guarded by an anti-loop rate limiter (max 5 recoveries per 60 seconds).
     */
    fun scheduleImmediateRecovery(context: Context, delayMs: Long = 1500L, reason: String = "crash") {
        if (!allowRecoveryNow(context)) return
        try {
            val intent = Intent(context, VpnWatchdogReceiver::class.java).apply {
                action = VpnWatchdogReceiver.ACTION_RECOVER_VPN
                putExtra(VpnWatchdogReceiver.EXTRA_REASON, reason)
            }
            val pi = PendingIntent.getBroadcast(
                context,
                7701,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val am = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceIn(500L, 15_000L)
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        } catch (_: Exception) {
        }
    }

    private fun allowRecoveryNow(context: Context): Boolean {
        return try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val now = System.currentTimeMillis()
            val windowStart = now - 60_000L
            val existing = prefs.getString(KEY_TIMESTAMPS, "").orEmpty()
                .split(',')
                .mapNotNull { it.toLongOrNull() }
                .filter { it >= windowStart }
                .toMutableList()
            if (existing.size >= MAX_RECOVERIES_PER_MINUTE) {
                return false
            }
            existing.add(now)
            prefs.edit().putString(KEY_TIMESTAMPS, existing.joinToString(",")).commit()
            true
        } catch (_: Exception) {
            true
        }
    }
}

class VpnWatchdogReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_RECOVER_VPN) return
        val app = context.applicationContext as? NullShieldApp ?: return
        val cfg = app.configStore.current
        if (!cfg.alwaysOnEnabled || !cfg.userDesiredActive) return
        if (RuntimeState.current.vpnStatus != VpnStatus.INACTIVE) return
        if (VpnService.prepare(context) == null) {
            NullShieldVpnService.start(context, isRecovery = true)
        }
    }

    companion object {
        const val ACTION_RECOVER_VPN = "com.nullshield.dns.ACTION_RECOVER_VPN"
        const val EXTRA_REASON = "extra_reason"
    }
}

class VpnWatchdogWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? NullShieldApp ?: return Result.success()
        val cfg = app.configStore.current
        if (cfg.alwaysOnEnabled && cfg.userDesiredActive && RuntimeState.current.vpnStatus == VpnStatus.INACTIVE) {
            if (VpnService.prepare(applicationContext) == null) {
                NullShieldVpnService.start(applicationContext, isRecovery = true)
            }
        }
        return Result.success()
    }
}
