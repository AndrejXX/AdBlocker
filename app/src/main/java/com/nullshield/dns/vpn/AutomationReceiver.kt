package com.nullshield.dns.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.VpnStatus
import kotlinx.coroutines.launch

class AutomationReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        when (action) {
            ACTION_CONTROL_START -> if (VpnService.prepare(context) == null) NullShieldVpnService.start(context)
            ACTION_CONTROL_STOP -> NullShieldVpnService.stop(context)
            ACTION_CONTROL_TOGGLE -> {
                when (RuntimeState.current.vpnStatus) {
                    VpnStatus.ACTIVE -> NullShieldVpnService.stop(context)
                    VpnStatus.PAUSED -> NullShieldVpnService.resume(context)
                    VpnStatus.INACTIVE -> if (VpnService.prepare(context) == null) NullShieldVpnService.start(context)
                }
            }
            ACTION_CONTROL_PAUSE -> {
                val mins = intent.getIntExtra("minutes", 15).coerceIn(1, 240)
                if (RuntimeState.current.vpnStatus == VpnStatus.ACTIVE) NullShieldVpnService.pause(context, mins)
            }
            ACTION_CONTROL_RESUME -> if (RuntimeState.current.vpnStatus == VpnStatus.PAUSED) NullShieldVpnService.resume(context)
            ACTION_CONTROL_SAFE_MODE -> {
                val mins = intent.getIntExtra("minutes", 10).coerceIn(1, 60)
                if (RuntimeState.current.vpnStatus == VpnStatus.ACTIVE) NullShieldVpnService.startSafeMode(context, mins)
            }
            ACTION_CONTROL_PROFILE -> {
                val name = intent.getStringExtra("profile") ?: return
                val app = context.applicationContext as? NullShieldApp ?: return
                if (app.configStore.applyNamedProfile(name) != null) {
                    app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
                }
            }
        }
    }

    companion object {
        const val ACTION_CONTROL_START = "com.nullshield.dns.CONTROL_START"
        const val ACTION_CONTROL_STOP = "com.nullshield.dns.CONTROL_STOP"
        const val ACTION_CONTROL_TOGGLE = "com.nullshield.dns.CONTROL_TOGGLE"
        const val ACTION_CONTROL_PAUSE = "com.nullshield.dns.CONTROL_PAUSE"
        const val ACTION_CONTROL_RESUME = "com.nullshield.dns.CONTROL_RESUME"
        const val ACTION_CONTROL_SAFE_MODE = "com.nullshield.dns.CONTROL_SAFE_MODE"
        const val ACTION_CONTROL_PROFILE = "com.nullshield.dns.CONTROL_PROFILE"
    }
}
