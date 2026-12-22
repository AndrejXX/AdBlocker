package com.nullshield.dns.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.io.File

class SilentInstallResultReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val silent = intent.getBooleanExtra(EXTRA_SILENT, true)
        val apkPath = intent.getStringExtra(EXTRA_APK_PATH).orEmpty()

        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                // Silent 24h mode: strictly zero prompts, zero notifications, zero interaction.
                if (!silent) {
                    val confirmIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(Intent.EXTRA_INTENT)
                    }
                    if (confirmIntent != null) {
                        runCatching {
                            confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            context.startActivity(confirmIntent)
                        }
                    }
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                if (apkPath.isNotBlank()) {
                    runCatching { File(apkPath).delete() }
                }
            }
            else -> {
                // Completely silent on failure; clean up temp APK.
                if (apkPath.isNotBlank()) {
                    runCatching { File(apkPath).delete() }
                }
            }
        }
    }

    companion object {
        const val EXTRA_SILENT = "extra_silent_install"
        const val EXTRA_APK_PATH = "extra_apk_path"
    }
}
