package com.nullshield.dns.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.NetworkTransportType
import com.nullshield.dns.data.VpnStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class RuntimeSnapshot(
    val vpnStatus: VpnStatus = VpnStatus.INACTIVE,
    val pauseStartedAtMs: Long = 0L,
    val pauseUntilMs: Long = 0L,
    val safeModeStartedAtMs: Long = 0L,
    val safeModeUntilMs: Long = 0L,
    val unprotectedTimerStartedAtMs: Long = 0L,
    val unprotectedAutoProtectUntilMs: Long = 0L,
    val privateDnsActive: Boolean = false,
    val captivePortalDetected: Boolean = false,
    val currentWifiSsid: String = "",
    val trustedWifiBypass: Boolean = false,
    val networkTransport: NetworkTransportType = NetworkTransportType.UNKNOWN
) {
    fun isSafeModeActive(nowMs: Long = System.currentTimeMillis()): Boolean {
        return vpnStatus == VpnStatus.ACTIVE && safeModeUntilMs > nowMs
    }
}

object RuntimeState {
    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    val current: RuntimeSnapshot
        get() = _state.value

    fun setVpnStatus(status: VpnStatus, pauseUntilMs: Long = 0L, pauseStartedAtMs: Long = 0L) {
        val cur = _state.value
        val clearSafe = status != VpnStatus.ACTIVE
        val clearUnprot = status != VpnStatus.INACTIVE
        _state.value = cur.copy(
            vpnStatus = status,
            pauseStartedAtMs = if (status == VpnStatus.PAUSED) {
                if (pauseStartedAtMs > 0L) pauseStartedAtMs else cur.pauseStartedAtMs.takeIf { it > 0L } ?: System.currentTimeMillis()
            } else 0L,
            pauseUntilMs = if (status == VpnStatus.PAUSED) pauseUntilMs else 0L,
            safeModeStartedAtMs = if (clearSafe) 0L else cur.safeModeStartedAtMs,
            safeModeUntilMs = if (clearSafe) 0L else cur.safeModeUntilMs,
            unprotectedTimerStartedAtMs = if (clearUnprot) 0L else cur.unprotectedTimerStartedAtMs,
            unprotectedAutoProtectUntilMs = if (clearUnprot) 0L else cur.unprotectedAutoProtectUntilMs
        )
    }

    fun setSafeMode(startedAtMs: Long, untilMs: Long) {
        _state.value = _state.value.copy(safeModeStartedAtMs = startedAtMs, safeModeUntilMs = untilMs)
    }

    fun setUnprotectedAutoProtectTimer(startedAtMs: Long, untilMs: Long) {
        _state.value = _state.value.copy(unprotectedTimerStartedAtMs = startedAtMs, unprotectedAutoProtectUntilMs = untilMs)
    }

    fun refreshSystemNetworkFlags(context: Context, knownCapabilities: NetworkCapabilities? = null) {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val activeNet = cm.activeNetwork
            var privateDns = false
            var captive = false
            var ssid = ""
            var transport = NetworkTransportType.UNKNOWN

            val caps = knownCapabilities ?: activeNet?.let { cm.getNetworkCapabilities(it) }
            if (caps != null) {
                captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                        transport = NetworkTransportType.WIFI
                        ssid = extractSsid(context, caps)
                    }
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                        transport = NetworkTransportType.CELLULAR
                    }
                }
            }

            if (activeNet != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val lp = cm.getLinkProperties(activeNet)
                if (lp != null && lp.isPrivateDnsActive) {
                    privateDns = true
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

            val app = context.applicationContext as? NullShieldApp
            val cfg = app?.configStore?.current
            val trustedBypass = if (cfg != null && cfg.trustedWifiEnabled && ssid.isNotBlank()) {
                cfg.trustedWifiSsids.any { it.equals(ssid, ignoreCase = true) }
            } else {
                false
            }

            val prev = _state.value
            if (prev.privateDnsActive != privateDns ||
                prev.captivePortalDetected != captive ||
                prev.currentWifiSsid != ssid ||
                prev.trustedWifiBypass != trustedBypass ||
                prev.networkTransport != transport
            ) {
                _state.value = prev.copy(
                    privateDnsActive = privateDns,
                    captivePortalDetected = captive,
                    currentWifiSsid = ssid,
                    trustedWifiBypass = trustedBypass,
                    networkTransport = transport
                )
            }
        } catch (_: Exception) {
        }
    }

    fun readCurrentWifiSsid(context: Context): String {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return ""
            val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                extractSsid(context, caps)
            } else {
                ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun extractSsid(context: Context, caps: NetworkCapabilities): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps.transportInfo as? WifiInfo
            val cleaned = cleanSsid(info?.ssid)
            if (cleaned.isNotBlank()) return cleaned
        }
        return try {
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            cleanSsid(wm?.connectionInfo?.ssid)
        } catch (_: Exception) {
            ""
        }
    }

    private fun cleanSsid(raw: String?): String {
        if (raw.isNullOrBlank()) return ""
        val trimmed = raw.trim().trim('"')
        if (trimmed.isBlank() || trimmed.equals("<unknown ssid>", ignoreCase = true)) return ""
        return trimmed
    }
}
