package com.nullshield.dns.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.VpnStatus

class BridgeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val app = context.applicationContext as? NullShieldApp ?: return

        when (action) {
            ACTION_CONTROL_START -> {
                if (VpnService.prepare(context) == null) {
                    NullShieldVpnService.start(context, isRecovery = false)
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
                            NullShieldVpnService.start(context, isRecovery = false)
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
            ACTION_TEMP_ALLOW_DOMAIN -> {
                val rawDomain = intent.getStringExtra("domain").orEmpty()
                val domain = ConfigStore.normalizeDomain(rawDomain) ?: return
                val minutes = intent.getIntExtra("minutes", 15).coerceIn(1, 1440)
                val includeSubdomains = intent.getBooleanExtra("include_subdomains", true)
                val target = if (includeSubdomains) domain else rawDomain.trim().trimEnd('.').lowercase()
                app.domainEngine.addTemporaryAllow(target, minutes)
                app.dnsCache.clear()
            }
            ACTION_ADD_ALLOW_DOMAIN -> {
                val rawDomain = intent.getStringExtra("domain").orEmpty()
                val includeSubdomains = intent.getBooleanExtra("include_subdomains", false)
                if (app.configStore.addWhitelist(rawDomain, includeSubdomains)) {
                    app.dnsCache.clear()
                }
            }
            ACTION_ADD_BLOCK_DOMAIN -> {
                val rawDomain = intent.getStringExtra("domain").orEmpty()
                val includeSubdomains = intent.getBooleanExtra("include_subdomains", true)
                if (app.configStore.addBlacklist(rawDomain, includeSubdomains)) {
                    app.dnsCache.clear()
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
        const val ACTION_TEMP_ALLOW_DOMAIN = "com.nullshield.dns.CONTROL_TEMP_ALLOW_DOMAIN"
        const val ACTION_ADD_ALLOW_DOMAIN = "com.nullshield.dns.CONTROL_ADD_ALLOW_DOMAIN"
        const val ACTION_ADD_BLOCK_DOMAIN = "com.nullshield.dns.CONTROL_ADD_BLOCK_DOMAIN"
    }
}
