package com.nullshield.dns.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.nullshield.dns.data.VpnStatus

/**
 * Public BroadcastReceiver for Tasker, MacroDroid, Automate, and ADB automation.
 * Supported actions:
 * - com.nullshield.dns.CONTROL_START
 * - com.nullshield.dns.CONTROL_STOP
 * - com.nullshield.dns.CONTROL_TOGGLE
 * - com.nullshield.dns.CONTROL_PAUSE (optional int extra: "minutes", default 15)
 * - com.nullshield.dns.CONTROL_RESUME
 */
class AutomationReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        when (action) {
            ACTION_CONTROL_START -> {
                if (VpnService.prepare(context) == null) {
                    NullShieldVpnService.start(context)
                }
            }
            ACTION_CONTROL_STOP -> {
                NullShieldVpnService.stop(context)
            }
            ACTION_CONTROL_TOGGLE -> {
                when (RuntimeState.current.vpnStatus) {
                    VpnStatus.ACTIVE -> NullShieldVpnService.stop(context)
                    VpnStatus.PAUSED -> NullShieldVpnService.resume(context)
                    VpnStatus.INACTIVE -> {
                        if (VpnService.prepare(context) == null) {
                            NullShieldVpnService.start(context)
                        }
                    }
                }
            }
            ACTION_CONTROL_PAUSE -> {
                val mins = intent.getIntExtra("minutes", 15).coerceIn(1, 240)
                if (RuntimeState.current.vpnStatus == VpnStatus.ACTIVE) {
                    NullShieldVpnService.pause(context, mins)
                }
            }
            ACTION_CONTROL_RESUME -> {
                if (RuntimeState.current.vpnStatus == VpnStatus.PAUSED) {
                    NullShieldVpnService.resume(context)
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
    }
}
