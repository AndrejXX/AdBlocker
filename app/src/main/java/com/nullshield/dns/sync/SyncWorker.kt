package com.nullshield.dns.sync

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.nullshield.dns.NullShieldApp

class SyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? NullShieldApp ?: return Result.failure()
        if (!app.configStore.current.autoSyncListsEnabled) return Result.success()
        val force = inputData.getBoolean(KEY_FORCE_RECOMPILE, false)
        val ok = app.listSyncManager.syncAll(forceRecompile = force)
        return if (ok) Result.success() else Result.retry()
    }

    companion object {
        const val KEY_FORCE_RECOMPILE = "force_recompile"
    }
}
