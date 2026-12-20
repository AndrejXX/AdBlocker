package com.nullshield.dns.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.RoutingMode

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val app = context.applicationContext as? NullShieldApp ?: return
        val cfg = app.configStore.current
        if (!cfg.autoStartOnBoot) return
        if (cfg.routingMode == RoutingMode.LOCAL_VPN && VpnService.prepare(context) == null) {
            NullShieldVpnService.start(context)
        }
    }
}
