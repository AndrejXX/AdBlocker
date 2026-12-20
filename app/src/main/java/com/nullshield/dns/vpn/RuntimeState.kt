package com.nullshield.dns.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.VpnStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class RuntimeSnapshot(
    val vpnStatus: VpnStatus = VpnStatus.INACTIVE,
    val activeRoutingMode: RoutingMode = RoutingMode.LOCAL_VPN,
    val pauseUntilMs: Long = 0L,
    val privateDnsActive: Boolean = false,
    val captivePortalDetected: Boolean = false
)

object RuntimeState {
    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    val current: RuntimeSnapshot
        get() = _state.value

    fun setVpnStatus(
        status: VpnStatus,
        pauseUntilMs: Long = 0L,
        routingMode: RoutingMode = _state.value.activeRoutingMode
    ) {
        _state.value = _state.value.copy(
            vpnStatus = status,
            pauseUntilMs = pauseUntilMs,
            activeRoutingMode = routingMode
        )
    }

    fun setPrivateDnsActive(active: Boolean) {
        if (_state.value.privateDnsActive != active) {
            _state.value = _state.value.copy(privateDnsActive = active)
        }
    }

    fun setCaptivePortalDetected(detected: Boolean) {
        if (_state.value.captivePortalDetected != detected) {
            _state.value = _state.value.copy(captivePortalDetected = detected)
        }
    }

    fun refreshSystemNetworkFlags(context: Context) {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val activeNet = cm.activeNetwork
            var privateDns = false
            var captive = false

            if (activeNet != null) {
                val caps = cm.getNetworkCapabilities(activeNet)
                if (caps != null) {
                    captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val lp = cm.getLinkProperties(activeNet)
                    if (lp != null && lp.isPrivateDnsActive) {
                        privateDns = true
                    }
                }
            }

            if (!privateDns) {
                val mode = runCatching {
                    Settings.Global.getString(context.contentResolver, "private_dns_mode")
                }.getOrNull()
                if (mode == "hostname") {
                    privateDns = true
                }
            }

            setPrivateDnsActive(privateDns)
            setCaptivePortalDetected(captive)
        } catch (_: Exception) {
        }
    }
}
