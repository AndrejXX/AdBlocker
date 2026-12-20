package com.nullshield.dns.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.ui.MainActivity
import kotlinx.coroutines.launch

class NullShieldTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val app = application as? NullShieldApp
        val rt = RuntimeState.current
        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                if (rt.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS && app != null) {
                    app.appScope.launch { app.shizukuManager.disableVpnFreePrivateDns() }
                } else {
                    NullShieldVpnService.stop(this)
                }
            }
            VpnStatus.PAUSED -> NullShieldVpnService.resume(this)
            VpnStatus.INACTIVE -> {
                val cfg = app?.configStore?.current
                if (cfg != null &&
                    cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS &&
                    app.shizukuManager.refreshStatusSync().isReady
                ) {
                    app.appScope.launch {
                        app.shizukuManager.enableVpnFreePrivateDns(cfg.shizukuDotHost)
                    }
                } else {
                    val prep = VpnService.prepare(this)
                    if (prep == null) {
                        NullShieldVpnService.start(this)
                    } else {
                        val launchIntent = Intent(this, MainActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            .putExtra(MainActivity.EXTRA_REQUEST_VPN, true)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                            val pi = PendingIntent.getActivity(
                                this,
                                101,
                                launchIntent,
                                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                            )
                            startActivityAndCollapse(pi)
                        } else {
                            @Suppress("DEPRECATION")
                            startActivityAndCollapse(launchIntent)
                        }
                    }
                }
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val app = application as? NullShieldApp
        val blocked = app?.activityLog?.getBlockedToday() ?: 0L
        val rt = RuntimeState.current

        tile.label = "NullShield"
        tile.state = when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> Tile.STATE_ACTIVE
            VpnStatus.PAUSED -> Tile.STATE_INACTIVE
            VpnStatus.INACTIVE -> Tile.STATE_INACTIVE
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (rt.vpnStatus) {
                VpnStatus.ACTIVE -> {
                    if (rt.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) "VPN-Free DoT" else "$blocked blocked"
                }
                VpnStatus.PAUSED -> "Paused"
                VpnStatus.INACTIVE -> "Off"
            }
        }
        tile.updateTile()
    }
}
