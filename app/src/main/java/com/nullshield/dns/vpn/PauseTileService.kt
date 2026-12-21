package com.nullshield.dns.vpn

import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.widget.NullShieldWidgetProvider

class PauseTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        when (RuntimeState.current.vpnStatus) {
            VpnStatus.ACTIVE -> NullShieldVpnService.pause(this, 5)
            VpnStatus.PAUSED -> NullShieldVpnService.resume(this)
            VpnStatus.INACTIVE -> Unit
        }
        refreshTile()
        runCatching { NullShieldWidgetProvider.refreshAll(this) }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val rt = RuntimeState.current
        tile.label = "Pause 5m"

        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Tap to pause"
                }
            }
            VpnStatus.PAUSED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val leftMin = ((rt.pauseUntilMs - System.currentTimeMillis()).coerceAtLeast(0L) / 60_000L) + 1L
                    tile.subtitle = "${leftMin}m left · Tap resume"
                }
            }
            VpnStatus.INACTIVE -> {
                tile.state = Tile.STATE_UNAVAILABLE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "VPN off"
                }
            }
        }
        tile.updateTile()
    }
}
