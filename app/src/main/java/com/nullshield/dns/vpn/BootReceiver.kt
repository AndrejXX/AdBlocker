package com.nullshield.dns.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.nullshield.dns.NullShieldApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val valid = action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
            action == Intent.ACTION_MY_PACKAGE_REPLACED ||
            action == "android.intent.action.QUICKBOOT_POWERON" ||
            action == "com.htc.intent.action.QUICKBOOT_POWERON"
        if (!valid) return

        val app = context.applicationContext as? NullShieldApp ?: return
        val cfg = app.configStore.current
        VpnWatchdogScheduler.ensureScheduled(context)

        val shouldStart = cfg.autoStartOnBoot || (cfg.alwaysOnEnabled && cfg.userDesiredActive)
        if (!shouldStart) return

        if (VpnService.prepare(context) == null) {
            val isRecovery = action == Intent.ACTION_MY_PACKAGE_REPLACED && cfg.userDesiredActive
            NullShieldVpnService.start(context, isRecovery = isRecovery)
        }
    }
}
