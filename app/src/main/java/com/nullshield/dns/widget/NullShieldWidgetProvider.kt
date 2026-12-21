package com.nullshield.dns.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.ui.MainActivity
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import java.text.NumberFormat
import java.util.Locale

class NullShieldWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (id in appWidgetIds) {
            updateSingleWidget(context, appWidgetManager, id)
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_WIDGET_TOGGLE) {
            when (RuntimeState.current.vpnStatus) {
                VpnStatus.ACTIVE -> NullShieldVpnService.stop(context)
                VpnStatus.PAUSED -> NullShieldVpnService.resume(context)
                VpnStatus.INACTIVE -> {
                    if (VpnService.prepare(context) == null) {
                        NullShieldVpnService.start(context)
                    } else {
                        val open = Intent(context, MainActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            .putExtra(MainActivity.EXTRA_REQUEST_VPN, true)
                        context.startActivity(open)
                    }
                }
            }
            refreshAll(context)
        }
    }

    companion object {
        const val ACTION_WIDGET_TOGGLE = "com.nullshield.dns.ACTION_WIDGET_TOGGLE"

        fun refreshAll(context: Context) {
            val mgr = AppWidgetManager.getInstance(context)
            val ids = mgr.getAppWidgetIds(ComponentName(context, NullShieldWidgetProvider::class.java))
            if (ids.isEmpty()) return
            for (id in ids) {
                updateSingleWidget(context, mgr, id)
            }
        }

        private fun updateSingleWidget(context: Context, mgr: AppWidgetManager, widgetId: Int) {
            val app = context.applicationContext as? NullShieldApp
            val rt = RuntimeState.current
            val theme = app?.let { AppThemeCatalog.resolveEffective(context, it.configStore.current) } ?: AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
            val blocked = app?.activityLog?.getBlockedToday() ?: 0L
            val numFmt = NumberFormat.getIntegerInstance(Locale.US)

            val views = RemoteViews(context.packageName, R.layout.widget_nullshield)

            val statusText: String
            val statusColor: Int
            when (rt.vpnStatus) {
                VpnStatus.ACTIVE -> {
                    statusText = if (rt.trustedWifiBypass) "Trusted Wi-Fi" else "Protected"
                    statusColor = theme.accent
                }
                VpnStatus.PAUSED -> {
                    statusText = "Paused"
                    statusColor = theme.warning
                }
                VpnStatus.INACTIVE -> {
                    statusText = "Unprotected"
                    statusColor = theme.danger
                }
            }

            views.setInt(R.id.widgetRoot, "setBackgroundColor", theme.surface)
            views.setTextColor(R.id.tvWidgetTitle, theme.textPrimary)
            views.setTextViewText(R.id.tvWidgetStatus, statusText)
            views.setTextColor(R.id.tvWidgetStatus, statusColor)
            views.setTextViewText(R.id.tvWidgetBlocked, "${numFmt.format(blocked)} blocked today")
            views.setTextColor(R.id.tvWidgetBlocked, theme.textSecondary)
            views.setInt(R.id.ivWidgetPower, "setColorFilter", statusColor)

            val openIntent = PendingIntent.getActivity(
                context,
                201,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widgetRoot, openIntent)

            val toggleIntent = PendingIntent.getBroadcast(
                context,
                202,
                Intent(context, NullShieldWidgetProvider::class.java).setAction(ACTION_WIDGET_TOGGLE),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.btnWidgetToggle, toggleIntent)

            mgr.updateAppWidget(widgetId, views)
        }
    }
}
