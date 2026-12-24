package com.nullshield.dns.ui

import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.ui.theme.AppThemeSpec

object BadgeLegendDialog {

    private data class LegendItem(
        val badge: String,
        val title: String,
        val description: String,
        val color: Int
    )

    fun show(context: Context, theme: AppThemeSpec) {
        val dp = context.resources.displayMetrics.density
        val iceBlue = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()

        val items = listOf(
            LegendItem(
                badge = "BLK",
                title = "Blocked Domain",
                description = "Domena je blokirana aktivnom blocklistom, crnom listom ili sigurnosnim pravilom. Naziv domene je crven.",
                color = theme.danger
            ),
            LegendItem(
                badge = "30 d",
                title = "First Seen in 30 Days",
                description = "Domena koju uređaj nije kontaktirao u zadnjih 30 dana. Informativna oznaka — ne znači nužno prijetnju.",
                color = iceBlue
            ),
            LegendItem(
                badge = "NEW",
                title = "New in Session",
                description = "Domena prvi put viđena u trenutnoj aktivnoj sesiji DNS loga.",
                color = iceBlue
            ),
            LegendItem(
                badge = "×2",
                title = "Repeat Queries",
                description = "Broj ponovljenih DNS upita za već poznatu, dopuštenu domenu koja još nije skenirana u Site Analysis.",
                color = theme.accent
            ),
            LegendItem(
                badge = "100",
                title = "Safety Score 75–100 (Safe)",
                description = "Spremljena ocjena iz Site Analysis — verificirana i sigurna domena.",
                color = theme.accent
            ),
            LegendItem(
                badge = "62",
                title = "Safety Score 40–74 (Caution)",
                description = "Umjeren rizik — otkrivena upozorenja, nova domena ili slabija DNS / TLS konfiguracija.",
                color = theme.warning
            ),
            LegendItem(
                badge = "25",
                title = "Safety Score 0–39 (High Risk)",
                description = "Visok ili kritičan rizik — prijava malvera, phishinga ili opasne reputacije.",
                color = theme.danger
            ),
            LegendItem(
                badge = "!",
                title = "Quick Risk Hint",
                description = "Brza heuristika detektirala potencijalni rizik (Punycode, rizični TLD ili lookalike). Tapni za puni sken.",
                color = theme.danger
            ),
            LegendItem(
                badge = "★PIN",
                title = "Watchlist Pinned",
                description = "Domena ili aplikacija koju si prikvačio na Watchlist radi lakšeg praćenja.",
                color = iceBlue
            ),
            LegendItem(
                badge = "SLEEP",
                title = "Screen-Off Traffic",
                description = "Pozadinski DNS upit poslan dok je ekran uređaja bio isključen.",
                color = theme.textSecondary
            ),
            LegendItem(
                badge = "0s",
                title = "Elapsed Time (0s / 2m / 1h)",
                description = "Lijevi stupac pokazuje koliko je vremena prošlo od zadnjeg DNS upita za tu domenu.",
                color = theme.textSecondary
            )
        )

        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, (4 * dp).toInt(), 0, (4 * dp).toInt())
        }

        items.forEachIndexed { idx, item ->
            val row = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding((2 * dp).toInt(), (8 * dp).toInt(), (2 * dp).toInt(), (8 * dp).toInt())
            }

            val badgeView = TextView(context).apply {
                text = item.badge
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(item.color)
                gravity = Gravity.CENTER
                maxLines = 1
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 4f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, item.color, if (theme.isLight) 0.10f else 0.16f))
                    setStroke((1.2f * dp).toInt().coerceAtLeast(1), item.color)
                }
            }

            val textCol = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((11 * dp).toInt(), 0, 0, 0)
            }
            textCol.addView(TextView(context).apply {
                text = item.title
                textSize = 12.5f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(theme.textPrimary)
            })
            textCol.addView(TextView(context).apply {
                text = item.description
                textSize = 11f
                setTextColor(theme.textSecondary)
                setLineSpacing(2f * dp, 1.05f)
                setPadding(0, (2 * dp).toInt(), 0, 0)
            })

            row.addView(badgeView, LinearLayout.LayoutParams((46 * dp).toInt(), (30 * dp).toInt()))
            row.addView(textCol, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            container.addView(row)

            if (idx < items.lastIndex) {
                container.addView(
                    View(context).apply { setBackgroundColor(theme.outlineSubtle) },
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (1 * dp).toInt().coerceAtLeast(1))
                )
            }
        }

        NullShieldDialogBuilder(context)
            .setTitle("Badge & Status Legend")
            .setBadge("LEGEND")
            .setView(container)
            .setPositiveButton("Close", null)
            .show()
    }
}
