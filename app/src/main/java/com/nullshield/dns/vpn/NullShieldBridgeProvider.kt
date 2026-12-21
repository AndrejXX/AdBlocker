package com.nullshield.dns.vpn

import android.content.ContentProvider
import android.content.ContentValues
import android.content.UriMatcher
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.VpnStatus

class NullShieldBridgeProvider : ContentProvider() {

    private val uriMatcher = UriMatcher(UriMatcher.NO_MATCH).apply {
        addURI(AUTHORITY, "status", MATCH_STATUS)
        addURI(AUTHORITY, "recent_blocks", MATCH_RECENT_BLOCKS)
    }

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? {
        val ctx = context ?: return null
        val app = ctx.applicationContext as? NullShieldApp ?: return null

        return when (uriMatcher.match(uri)) {
            MATCH_STATUS -> buildStatusCursor(app)
            MATCH_RECENT_BLOCKS -> buildRecentBlocksCursor(app, uri)
            else -> null
        }
    }

    private fun buildStatusCursor(app: NullShieldApp): Cursor {
        val rt = RuntimeState.current
        val cfg = app.configStore.current
        val now = System.currentTimeMillis()

        val stateStr = when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> "ACTIVE"
            VpnStatus.PAUSED -> "PAUSED"
            VpnStatus.INACTIVE -> "STOPPED"
        }
        val pauseRemainSec = if (rt.vpnStatus == VpnStatus.PAUSED && rt.pauseUntilMs > now) {
            ((rt.pauseUntilMs - now) / 1000L).coerceAtLeast(0L)
        } else {
            0L
        }
        val vpnRunning = if (rt.vpnStatus == VpnStatus.INACTIVE) 0 else 1
        val blockedToday = app.activityLog.getBlockedToday().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

        val browserPolicy = when {
            BROWSER_PKG in cfg.excludedPackages -> AppDnsPolicy.BYPASS.name
            BROWSER_PKG in cfg.blockedPackages -> AppDnsPolicy.BLOCK_ALL.name
            BROWSER_PKG in cfg.lightPackages -> AppDnsPolicy.LIGHT.name
            else -> AppDnsPolicy.FILTER.name
        }

        val cols = arrayOf(
            "state",
            "pause_remaining_sec",
            "blocked_today",
            "vpn_running",
            "theme_id",
            "browser_policy"
        )
        return MatrixCursor(cols, 1).apply {
            addRow(
                arrayOf<Any>(
                    stateStr,
                    pauseRemainSec,
                    blockedToday,
                    vpnRunning,
                    cfg.themeId,
                    browserPolicy
                )
            )
        }
    }

    private fun buildRecentBlocksCursor(app: NullShieldApp, uri: Uri): Cursor {
        val pkgFilter = uri.getQueryParameter("pkg").orEmpty().trim()
        val windowSec = uri.getQueryParameter("window_sec")?.toLongOrNull()?.coerceIn(1L, 3600L) ?: 60L
        val limit = uri.getQueryParameter("limit")?.toIntOrNull()?.coerceIn(1, 100) ?: 30
        val cutoffMs = System.currentTimeMillis() - (windowSec * 1000L)

        val entries = app.activityLog.recentEntriesSnapshot(limit = 300)
        val blockedRecent = entries.asSequence()
            .filter { it.action == DnsAction.BLOCKED && it.timestampMs >= cutoffMs }
            .toList()

        val scoped = if (pkgFilter.isNotBlank()) {
            val exactPkg = blockedRecent.filter { it.appPackage == pkgFilter }
            // Fallback to global recent blocks when OS UID attribution is empty (e.g. Android 8/9 or unattributed)
            if (exactPkg.isNotEmpty()) exactPkg else blockedRecent
        } else {
            blockedRecent
        }.take(limit)

        val cols = arrayOf("domain", "timestamp_ms", "reason", "package_name")
        return MatrixCursor(cols, scoped.size).apply {
            for (e in scoped) {
                addRow(arrayOf<Any>(e.domain, e.timestampMs, e.reason.name, e.appPackage))
            }
        }
    }

    override fun getType(uri: Uri): String? = when (uriMatcher.match(uri)) {
        MATCH_STATUS -> "vnd.android.cursor.item/vnd.nullshield.status"
        MATCH_RECENT_BLOCKS -> "vnd.android.cursor.dir/vnd.nullshield.recent_blocks"
        else -> null
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0

    companion object {
        const val AUTHORITY = "com.nullshield.dns.bridge"
        const val BROWSER_PKG = "hr.hudbrowser.app"
        private const val MATCH_STATUS = 1
        private const val MATCH_RECENT_BLOCKS = 2
    }
}
