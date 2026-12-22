package com.nullshield.dns.update

import android.content.Context
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.nullshield.dns.NullShieldApp

class AppUpdateWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? NullShieldApp ?: return Result.success()
        val cfg = app.configStore.current
        if (!cfg.autoUpdateAppEnabled) return Result.success()

        // Silently skip if unknown-sources install permission is not granted (zero alerts/prompts).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !applicationContext.packageManager.canRequestPackageInstalls()
        ) {
            return Result.success()
        }

        val release = UpdateChecker.checkLatestRelease(cfg.updateRepo).getOrNull()
            ?: return Result.retry()

        val apkUrl = release.apkDownloadUrl
        if (!release.isNewer || apkUrl.isNullOrBlank()) {
            return Result.success()
        }

        val apkFile = UpdateChecker.downloadAndPrepareApk(applicationContext, apkUrl).getOrNull()
            ?: return Result.retry()

        UpdateChecker.installApkSession(applicationContext, apkFile, silent = true)
        return Result.success()
    }
}
