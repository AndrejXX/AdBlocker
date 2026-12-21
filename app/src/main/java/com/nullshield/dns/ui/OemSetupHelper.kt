package com.nullshield.dns.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import java.util.Locale

enum class OemBrand(val displayName: String) {
    XIAOMI("Xiaomi / Redmi / POCO (HyperOS & MIUI)"),
    SAMSUNG("Samsung (One UI)"),
    OPPO_ONEPLUS("Oppo / OnePlus / Realme (ColorOS / OxygenOS)"),
    HUAWEI_HONOR("Huawei / Honor (EMUI / MagicOS)"),
    VIVO("Vivo / iQOO (Funtouch / OriginOS)"),
    AOSP("Google Pixel / Nothing / Motorola / AOSP")
}

data class OemGuideInfo(
    val brand: OemBrand,
    val detectedLabel: String,
    val osVersionLabel: String,
    val stepsText: String,
    val hasOemAutostart: Boolean
)

object OemSetupHelper {

    fun detectBrand(): OemBrand {
        val manu = (Build.MANUFACTURER ?: "").lowercase(Locale.ROOT)
        val brand = (Build.BRAND ?: "").lowercase(Locale.ROOT)
        val combined = "$manu $brand"
        return when {
            combined.contains("xiaomi") || combined.contains("redmi") || combined.contains("poco") -> OemBrand.XIAOMI
            combined.contains("samsung") -> OemBrand.SAMSUNG
            combined.contains("oppo") || combined.contains("oneplus") || combined.contains("realme") -> OemBrand.OPPO_ONEPLUS
            combined.contains("huawei") || combined.contains("honor") -> OemBrand.HUAWEI_HONOR
            combined.contains("vivo") || combined.contains("iqoo") -> OemBrand.VIVO
            else -> OemBrand.AOSP
        }
    }

    fun buildGuide(brand: OemBrand, isDetectedDevice: Boolean): OemGuideInfo {
        val sdk = Build.VERSION.SDK_INT
        val rel = Build.VERSION.RELEASE ?: sdk.toString()
        val model = "${Build.MANUFACTURER.orEmpty().trim()} ${Build.MODEL.orEmpty().trim()}".trim()
        val osLabel = when (brand) {
            OemBrand.XIAOMI -> if (sdk >= 34) "HyperOS · Android $rel (API $sdk)" else "MIUI · Android $rel (API $sdk)"
            OemBrand.SAMSUNG -> "One UI · Android $rel (API $sdk)"
            OemBrand.OPPO_ONEPLUS -> "ColorOS / OxygenOS · Android $rel (API $sdk)"
            OemBrand.HUAWEI_HONOR -> "EMUI / MagicOS · Android $rel (API $sdk)"
            OemBrand.VIVO -> "Funtouch / OriginOS · Android $rel (API $sdk)"
            OemBrand.AOSP -> "Android $rel (API $sdk)"
        }
        val detectedLabel = if (isDetectedDevice && model.isNotBlank()) {
            "$model (Detected)"
        } else {
            "${brand.displayName} (Preview)"
        }

        val batteryStep = when (brand) {
            OemBrand.XIAOMI -> if (sdk >= 34) {
                "1. Battery: App Info -> Battery -> select 'No restrictions'."
            } else {
                "1. Battery: Battery saver -> select 'No restrictions'."
            }
            OemBrand.SAMSUNG -> if (sdk >= 34) {
                "1. Battery: App Info -> Battery -> select 'Unrestricted', then add NullShield to Device Care -> Battery -> Background usage limits -> Never auto sleeping apps."
            } else {
                "1. Battery: App Info -> Battery -> 'Unrestricted' + disable 'Put unused apps to sleep' for NullShield."
            }
            OemBrand.OPPO_ONEPLUS ->
                "1. Battery: App Info -> Battery usage -> enable 'Allow background activity' and 'Allow foreground activity'."
            OemBrand.HUAWEI_HONOR ->
                "1. Battery: App Launch -> turn OFF 'Manage automatically' and enable all 3 toggles (Auto-launch, Secondary launch, Run in background)."
            OemBrand.VIVO ->
                "1. Battery: App Info -> Battery -> select 'Unrestricted' (High background power consumption ON)."
            OemBrand.AOSP -> if (sdk >= 34) {
                "1. Battery: App Info -> App battery usage -> allow background usage -> tap text -> select 'Unrestricted'."
            } else {
                "1. Battery: App Info -> Battery -> select 'Unrestricted'."
            }
        }

        val autostartStep = when (brand) {
            OemBrand.XIAOMI -> "2. Autostart: Tap Autostart below -> enable 'Background autostart' for NullShield."
            OemBrand.OPPO_ONEPLUS -> "2. Auto-launch: Tap Autostart below -> allow NullShield to auto-launch after reboot."
            OemBrand.HUAWEI_HONOR -> "2. Auto-launch: Verify 'Auto-launch' stays ON in App Launch so NullShield starts after reboot."
            OemBrand.VIVO -> "2. Autostart: Tap Autostart below -> enable Autostart for NullShield."
            OemBrand.SAMSUNG -> "2. Boot Start: Keep 'Auto-start on device boot' ON (Samsung handles boot directly when Unrestricted)."
            OemBrand.AOSP -> "2. Boot Start: Keep 'Auto-start on device boot' ON (no extra OEM autostart gate on AOSP)."
        }

        val vpnStep = if (sdk >= 30) {
            "3. Always-On VPN: Tap VPN below -> gear icon next to NullShield -> enable 'Always-on VPN' (leave 'Block connections without VPN' OFF unless desired)."
        } else {
            "3. Always-On VPN: Tap VPN below -> gear icon next to NullShield -> enable 'Always-on VPN'."
        }

        val dnsStep = if (sdk >= 28) {
            "4. Private DNS: Tap DNS below -> set Private DNS to 'Off' so system DoT does not bypass NullShield."
        } else {
            "4. Network: Ensure no competing VPN app is set to Always-on."
        }

        val recentsTip = when (brand) {
            OemBrand.XIAOMI, OemBrand.OPPO_ONEPLUS, OemBrand.HUAWEI_HONOR, OemBrand.VIVO ->
                "\n5. Recents Lock (recommended): Open Recent Apps -> long-press NullShield -> tap the Lock icon so RAM cleaner never kills it."
            else -> ""
        }

        val steps = "$batteryStep\n$autostartStep\n$vpnStep\n$dnsStep$recentsTip"
        val hasAutostart = brand in setOf(OemBrand.XIAOMI, OemBrand.OPPO_ONEPLUS, OemBrand.HUAWEI_HONOR, OemBrand.VIVO)

        return OemGuideInfo(
            brand = brand,
            detectedLabel = detectedLabel,
            osVersionLabel = osLabel,
            stepsText = steps,
            hasOemAutostart = hasAutostart
        )
    }

    fun openBatteryShortcut(context: Context) {
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${context.packageName}")
            }
            context.startActivity(intent)
        } catch (_: Exception) {
            try {
                context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                openAppDetails(context)
            }
        }
    }

    fun openVpnShortcut(context: Context) {
        try {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Exception) {
            try {
                context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
            } catch (_: Exception) {
                context.startActivity(Intent(Settings.ACTION_SETTINGS))
            }
        }
    }

    fun openPrivateDnsShortcut(context: Context) {
        try {
            context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
        } catch (_: Exception) {
            try {
                context.startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (_: Exception) {
            }
        }
    }

    fun openAutostartShortcut(context: Context) {
        val candidates = listOf(
            ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
            ComponentName("com.miui.securitycenter", "com.miui.powercenter.PowerSettings"),
            ComponentName("com.samsung.android.lool", "com.samsung.android.sm.battery.ui.BatteryActivity"),
            ComponentName("com.samsung.android.sm_cn", "com.samsung.android.sm.ui.ram.AutoRunActivity"),
            ComponentName("com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"),
            ComponentName("com.huawei.systemmanager", "com.huawei.systemmanager.optimize.process.ProtectActivity"),
            ComponentName("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"),
            ComponentName("com.oppo.safe", "com.oppo.safe.permission.startup.StartupAppListActivity"),
            ComponentName("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity"),
            ComponentName("com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"),
            ComponentName("com.asus.mobilemanager", "com.asus.mobilemanager.autostart.AutoStartActivity")
        )
        for (cn in candidates) {
            try {
                val intent = Intent().setComponent(cn)
                if (context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY) != null) {
                    context.startActivity(intent)
                    return
                }
            } catch (_: Exception) {
            }
        }
        openAppDetails(context)
        Toast.makeText(context, "Opened App Info — check Battery & Autostart permissions", Toast.LENGTH_LONG).show()
    }

    fun openAppDetails(context: Context) {
        try {
            context.startActivity(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = Uri.parse("package:${context.packageName}")
                }
            )
        } catch (_: Exception) {
            try {
                context.startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (_: Exception) {
            }
        }
    }
}
