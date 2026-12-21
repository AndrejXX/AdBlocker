package com.nullshield.dns.vpn

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.AppDnsPolicy
import kotlinx.coroutines.launch

class NewAppPolicyActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_SET_POLICY) return
        val pkg = intent.getStringExtra(EXTRA_PKG) ?: return
        val label = intent.getStringExtra(EXTRA_LABEL) ?: pkg
        val policyName = intent.getStringExtra(EXTRA_POLICY) ?: return
        val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)

        val app = context.applicationContext as? NullShieldApp ?: return
        val policy = runCatching { AppDnsPolicy.valueOf(policyName) }.getOrNull() ?: return

        app.configStore.setAppPolicy(pkg, policy)
        if (policy == AppDnsPolicy.BYPASS) {
            NullShieldVpnService.reload(context)
        } else if (policy == AppDnsPolicy.LIGHT && !app.domainEngine.hasLightDatabaseOnDisk()) {
            app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
        }
        if (notifId > 0) {
            runCatching { (context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)?.cancel(notifId) }
        }
        Toast.makeText(context, "$label -> ${policy.name}", Toast.LENGTH_SHORT).show()
    }

    companion object {
        const val ACTION_SET_POLICY = "com.nullshield.dns.ACTION_SET_NEW_APP_POLICY"
        const val EXTRA_PKG = "pkg"
        const val EXTRA_LABEL = "label"
        const val EXTRA_POLICY = "policy"
        const val EXTRA_NOTIF_ID = "notif_id"
    }
}
