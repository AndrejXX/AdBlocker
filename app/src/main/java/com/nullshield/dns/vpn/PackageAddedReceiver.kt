package com.nullshield.dns.vpn

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppDnsPolicy

class PackageAddedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg.isBlank() || pkg == context.packageName) return
        val app = context.applicationContext as? NullShieldApp ?: return
        if (!app.configStore.current.notifyNewAppsEnabled) return

        val label = runCatching {
            val info = context.packageManager.getApplicationInfo(pkg, 0)
            context.packageManager.getApplicationLabel(info).toString().ifBlank { pkg }
        }.getOrDefault(pkg)

        val notifId = 3100 + (pkg.hashCode() and 0xFF)
        fun actionPi(policy: AppDnsPolicy, reqOffset: Int): PendingIntent {
            val i = Intent(context, NewAppPolicyActionReceiver::class.java).apply {
                action = NewAppPolicyActionReceiver.ACTION_SET_POLICY
                putExtra(NewAppPolicyActionReceiver.EXTRA_PKG, pkg)
                putExtra(NewAppPolicyActionReceiver.EXTRA_LABEL, label)
                putExtra(NewAppPolicyActionReceiver.EXTRA_POLICY, policy.name)
                putExtra(NewAppPolicyActionReceiver.EXTRA_NOTIF_ID, notifId)
            }
            return PendingIntent.getBroadcast(context, notifId * 10 + reqOffset, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }

        val notif = NotificationCompat.Builder(context, NullShieldApp.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle("New App Installed: $label")
            .setContentText("Default: Full Filtering · Quick DNS policy:")
            .setAutoCancel(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, "Light", actionPi(AppDnsPolicy.LIGHT, 1))
            .addAction(0, "Bypass", actionPi(AppDnsPolicy.BYPASS, 2))
            .addAction(0, "Kill-Switch", actionPi(AppDnsPolicy.BLOCK_ALL, 3))
            .build()

        runCatching {
            (context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)?.notify(notifId, notif)
        }
    }
}
