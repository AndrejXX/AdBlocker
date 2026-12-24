package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextUtils
import android.text.style.BackgroundColorSpan
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.engine.RiskSeverity
import com.nullshield.dns.engine.SecurityCheckItem
import com.nullshield.dns.engine.SiteForensicsReport
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.RiskGaugeView
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object SiteReportViewRenderer {

    private val numFmt = NumberFormat.getIntegerInstance(Locale.US)

    private fun iceBlue(theme: AppThemeSpec): Int =
        if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()

    fun renderInto(
        context: Context,
        container: LinearLayout,
        app: NullShieldApp,
        report: SiteForensicsReport,
        theme: AppThemeSpec,
        onRescanRequested: ((activeProbe: Boolean) -> Unit)? = null
    ) {
        val dp = context.resources.displayMetrics.density
        val blue = iceBlue(theme)
        container.removeAllViews()

        // ======================================================================
        // 1. EXECUTIVE VERDICT HERO CARD
        // ======================================================================
        val heroCard = makeHairlineCard(context, theme, dp, padDp = 12)
        val heroSplit = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val gauge = RiskGaugeView(context).apply {
            setSafety(report.safetyScore, theme)
        }
        val tierColor = colorForSafety(report.safetyScore, theme)

        val heroRight = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((14 * dp).toInt(), 0, 0, 0)
        }

        // Domain + flat status pill
        val titleRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val tvDomain = TextView(context).apply {
            text = report.domain
            textSize = 15.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(if (report.localAction == "BLOCKED") theme.danger else theme.textPrimary)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.MIDDLE
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = (6 * dp).toInt()
            }
        }
        val tierPillText = if (report.safetyScore >= 85) "VERIFIED · SAFE" else report.riskTier.label
        val tvTierPill = TextView(context).apply {
            text = tierPillText
            textSize = 8.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(tierColor)
            setPadding((6 * dp).toInt(), (3 * dp).toInt(), (6 * dp).toInt(), (3 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else 8f * dp
                setColor(ColorUtils.blendARGB(theme.surface, tierColor, if (theme.isLight) 0.10f else 0.16f))
                setStroke((1f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(tierColor, 130))
            }
        }
        titleRow.addView(tvDomain)
        titleRow.addView(tvTierPill)
        heroRight.addView(titleRow)

        val timeFmt = SimpleDateFormat("HH:mm", Locale.US).format(Date(report.scannedAtMs))
        val durStr = if (report.scanDurationMs > 0L) " · ${report.scanDurationMs} ms" else ""
        val tvMeta = TextView(context).apply {
            text = "Root: ${report.rootDomain} · Scanned $timeFmt$durStr"
            textSize = 9.5f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textSecondary)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setPadding(0, (3 * dp).toInt(), 0, (7 * dp).toInt())
        }
        heroRight.addView(tvMeta)

        // 3 stacked precision micro-bars (Phishing, Malware, Trust & Infra)
        val trustPct = (100 - report.trustInfraScore).coerceIn(0, 100)
        heroRight.addView(makeStackedMicroBar(context, "Phishing", report.phishingScore, colorForRisk(report.phishingScore, theme), theme, dp))
        heroRight.addView(makeStackedMicroBar(context, "Malware", report.malwareScore, colorForRisk(report.malwareScore, theme), theme, dp))
        heroRight.addView(makeStackedMicroBar(context, "Trust & Infra", trustPct, blue, theme, dp, bottomGap = false))

        heroSplit.addView(gauge, LinearLayout.LayoutParams((108 * dp).toInt(), (108 * dp).toInt()))
        heroSplit.addView(heroRight, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        heroCard.addView(heroSplit)

        if (report.diffNotes.isNotEmpty()) {
            val tvDiff = TextView(context).apply {
                text = "DIFF: " + report.diffNotes.joinToString(" · ")
                textSize = 9.5f
                typeface = Typeface.MONOSPACE
                setTextColor(blue)
                setPadding((8 * dp).toInt(), (5 * dp).toInt(), (8 * dp).toInt(), (5 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 3f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, blue, 0.10f))
                    setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(blue, 120))
                }
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = (9 * dp).toInt()
                }
            }
            heroCard.addView(tvDiff)
        }
        container.addView(heroCard)

        // ======================================================================
        // 2. COMPACT 4-BUTTON NEUTRAL HAIRLINE ACTION BAR
        // ======================================================================
        val actionBar = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (10 * dp).toInt()
            }
        }

        fun makeGhostActBtn(label: String, textCol: Int, onClick: () -> Unit): TextView = TextView(context).apply {
            text = label
            textSize = 10f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(textCol)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            maxLines = 1
            setPadding((4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else 9f * dp
                setColor(theme.surface)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
            setOnClickListener { onClick() }
        }

        val lp4 = { isLast: Boolean ->
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (!isLast) marginEnd = (6 * dp).toInt()
            }
        }

        actionBar.addView(makeGhostActBtn("BLOCK", theme.danger) {
            app.domainEngine.removeTemporaryAllow(report.rootDomain, includeSubdomains = true)
            app.configStore.addBlacklist(report.rootDomain, includeSubdomains = true, note = "Blocked from Site Analysis")
            app.activityLog.reclassifyDomain(report.rootDomain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, true)
            Toast.makeText(context, "Blocked *.${report.rootDomain}", Toast.LENGTH_SHORT).show()
        }, lp4(false))

        actionBar.addView(makeGhostActBtn("ALLOW", theme.accent) {
            app.configStore.addWhitelist(report.domain, includeSubdomains = false, note = "Allowed from Site Analysis")
            app.activityLog.reclassifyDomain(report.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, false)
            Toast.makeText(context, "Allowed ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lp4(false))

        actionBar.addView(makeGhostActBtn("RESCAN", theme.textPrimary) {
            onRescanRequested?.invoke(report.activeProbeUsed)
        }, lp4(false))

        actionBar.addView(makeGhostActBtn("EXPORT MD", blue) {
            val md = report.toMarkdownReport()
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("nullshield_forensics", md))
            Toast.makeText(context, "Markdown copied · Opening Share…", Toast.LENGTH_SHORT).show()
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "NullShield Forensics · ${report.domain} (Safety ${report.safetyScore}/100)")
                putExtra(Intent.EXTRA_TEXT, md)
            }
            runCatching { context.startActivity(Intent.createChooser(share, "Export Site Analysis (Markdown)")) }
        }, lp4(true))

        container.addView(actionBar)

        // ======================================================================
        // 3. COMPACT RED FLAGS STRIP (only when flags exist; tap jumps to tab)
        // ======================================================================
        var selectedTabIndex = 0
        val tabContentBox = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (10 * dp).toInt()
            }
        }
        val tabChipViews = mutableListOf<TextView>()
        lateinit var switchSubTab: (Int) -> Unit

        if (report.redFlags.isNotEmpty()) {
            val rfHeader = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (5 * dp).toInt()
                }
            }
            rfHeader.addView(TextView(context).apply {
                text = "FINDINGS & ALERTS (${report.redFlags.size})"
                textSize = 9.5f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(theme.textTertiary)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
            if (report.redFlags.size > 1) {
                rfHeader.addView(TextView(context).apply {
                    text = "SWIPE ›"
                    textSize = 9f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(theme.textSecondary)
                })
            }
            container.addView(rfHeader)

            val hRow = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
            val hScroll = HorizontalScrollView(context).apply {
                isHorizontalScrollBarEnabled = false
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (10 * dp).toInt()
                }
                addView(hRow)
            }
            val cardW = if (report.redFlags.size == 1) ViewGroup.LayoutParams.MATCH_PARENT else (248 * dp).toInt()
            report.redFlags.forEachIndexed { idx, flag ->
                val sevCol = when (flag.severity) {
                    RiskSeverity.CRITICAL -> theme.danger
                    RiskSeverity.WARN -> theme.warning
                    RiskSeverity.INFO -> blue
                }
                val itemRow = LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    isClickable = true
                    isFocusable = true
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.RECTANGLE
                        cornerRadius = if (theme.isEditorial) 3f * dp else 10f * dp
                        setColor(theme.surface)
                        setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
                    }
                    layoutParams = LinearLayout.LayoutParams(cardW, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        if (idx < report.redFlags.lastIndex) marginEnd = (7 * dp).toInt()
                    }
                    setOnClickListener { switchSubTab(flag.tabIndex) }
                }
                val stripe = View(context).apply { setBackgroundColor(sevCol) }
                val bodyCol = LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding((9 * dp).toInt(), (7 * dp).toInt(), (9 * dp).toInt(), (7 * dp).toInt())
                }
                bodyCol.addView(TextView(context).apply {
                    text = "${flag.severity.name} · ${flag.title}"
                    textSize = 11f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(if (flag.severity == RiskSeverity.CRITICAL) sevCol else theme.textPrimary)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                })
                bodyCol.addView(TextView(context).apply {
                    text = flag.detail
                    textSize = 10f
                    setTextColor(theme.textSecondary)
                    maxLines = 2
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding(0, (2 * dp).toInt(), 0, 0)
                })
                itemRow.addView(stripe, LinearLayout.LayoutParams((3 * dp).toInt(), ViewGroup.LayoutParams.MATCH_PARENT))
                itemRow.addView(bodyCol, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                hRow.addView(itemRow)
            }
            container.addView(hScroll)
        }

        // ======================================================================
        // 4. 5 EDITORIAL UNDERLINE TABS (Overview, Phishing, DNS & Mail, Infra, TLS & Web)
        // ======================================================================
        val tabTitles = listOf("Overview", "Phishing", "DNS & Mail", "Infra", "TLS & Web")
        val tabsRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = ThemeStyler.editorialRowDividerDrawable(context, theme)
        }
        val tabsScroll = HorizontalScrollView(context).apply {
            isHorizontalScrollBarEnabled = false
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            addView(tabsRow)
        }

        switchSubTab = { idx ->
            selectedTabIndex = idx.coerceIn(0, 4)
            tabChipViews.forEachIndexed { i, tv ->
                val active = (i == selectedTabIndex)
                val alerts = report.alertCountForTab(i)
                val baseLabel = tabTitles[i]
                tv.text = if (alerts > 0) "$baseLabel ($alerts)" else baseLabel
                if (theme.isEditorial) {
                    tv.background = ThemeStyler.editorialTabDrawable(context, theme, active)
                    tv.setTextColor(when {
                        active -> theme.textPrimary
                        alerts > 0 -> theme.warning
                        else -> theme.textSecondary
                    })
                } else {
                    val stroke = if (active) theme.textPrimary else theme.outline
                    val fill = if (active) theme.surfaceVariant else theme.surface
                    tv.background = ThemeStyler.pillDrawable(context, theme, fill, stroke)
                    tv.setTextColor(if (active) theme.textPrimary else theme.textSecondary)
                }
            }
            tabContentBox.removeAllViews()
            when (selectedTabIndex) {
                0 -> renderOverviewTab(context, tabContentBox, app, report, theme, dp)
                1 -> renderPhishingTab(context, tabContentBox, report, theme, dp)
                2 -> renderDnsMailTab(context, tabContentBox, report, theme, dp)
                3 -> renderInfraTab(context, tabContentBox, report, theme, dp)
                4 -> renderTlsWebTab(context, tabContentBox, report, theme, dp, onRescanRequested)
            }
        }

        tabTitles.forEachIndexed { idx, label ->
            val chip = TextView(context).apply {
                text = label
                textSize = 11.5f
                setTypeface(typeface, Typeface.BOLD)
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                setPadding((10 * dp).toInt(), (9 * dp).toInt(), (10 * dp).toInt(), (9 * dp).toInt())
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = if (theme.isEditorial) 0 else (4 * dp).toInt()
                }
                setOnClickListener { switchSubTab(idx) }
            }
            tabChipViews.add(chip)
            tabsRow.addView(chip)
        }
        container.addView(tabsScroll)
        container.addView(tabContentBox)
        switchSubTab(0)

        // ======================================================================
        // 5. COMPACT FOOTER UTILITY ROW (TEMP 15m / PIN / COPY MD)
        // ======================================================================
        val utilRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (6 * dp).toInt()
                bottomMargin = (8 * dp).toInt()
            }
        }
        val lp3 = { isLast: Boolean ->
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (!isLast) marginEnd = (6 * dp).toInt()
            }
        }
        utilRow.addView(makeGhostActBtn("TEMP 15m", theme.warning) {
            app.domainEngine.addTemporaryAllow(report.domain, 15)
            app.dnsCache.clear()
            app.activityLog.reclassifyDomain(report.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, false)
            Toast.makeText(context, "Temporarily allowed (15m): ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lp3(false))

        val isPinned = report.domain in app.configStore.current.watchlistDomains
        utilRow.addView(makeGhostActBtn(if (isPinned) "UNPIN" else "PIN ★", theme.textSecondary) {
            val added = app.configStore.toggleWatchlistDomain(report.domain)
            Toast.makeText(context, if (added) "Pinned ${report.domain}" else "Unpinned ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lp3(false))

        utilRow.addView(makeGhostActBtn("COPY MD", theme.textSecondary) {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("nullshield_forensics", report.toMarkdownReport()))
            Toast.makeText(context, "Markdown report copied", Toast.LENGTH_SHORT).show()
        }, lp3(true))
        container.addView(utilRow)
    }

    // ==========================================================================
    // SUB-TAB 0: OVERVIEW (Local Verdict + Public Reputation + Threat Matrix + KPI Strip)
    // ==========================================================================
    private fun renderOverviewTab(
        ctx: Context,
        box: LinearLayout,
        app: NullShieldApp,
        r: SiteForensicsReport,
        theme: AppThemeSpec,
        dp: Float
    ) {
        val blue = iceBlue(theme)

        // 1) LOCAL ENGINE VERDICT
        box.addView(makeSectionLabel(ctx, "LOCAL ENGINE VERDICT", theme, dp))
        val localCard = makeHairlineCard(ctx, theme, dp, padDp = 0)
        val policyColor = if (r.localAction == "BLOCKED") theme.danger else theme.accent
        val ruleTotal = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: app.configStore.current.compiledRuleCount
        val matchStr = when {
            r.localSourceName.isNotBlank() -> r.localSourceName
            r.localAction == "BLOCKED" -> r.localRuleDetail.ifBlank { "Matched local rule" }
            else -> "None (${numFmt.format(ruleTotal)} rules)"
        }
        val lookupStr = if (r.localLatencyMicros >= 1000L) {
            String.format(Locale.US, "%.2f ms", r.localLatencyMicros / 1000.0)
        } else {
            String.format(Locale.US, "%.2f ms", (r.localLatencyMicros / 1000.0).coerceAtLeast(0.01))
        }
        localCard.addView(makeTableRow(ctx, "Policy:", r.localAction, policyColor, theme, dp, dividerBelow = true))
        localCard.addView(makeTableRow(ctx, "Filter Match:", matchStr, theme.textPrimary, theme, dp, dividerBelow = true))
        localCard.addView(makeTableRow(ctx, "Lookup:", lookupStr, theme.textPrimary, theme, dp, dividerBelow = false))
        box.addView(localCard)

        // 2) PUBLIC REPUTATION & POPULARITY (Trustpilot + Tranco + urlscan.io + Quick Verify)
        box.addView(makeSectionLabel(ctx, "PUBLIC REPUTATION & POPULARITY", theme, dp))
        val repCard = makeHairlineCard(ctx, theme, dp, padDp = 0)
        val rep = r.reputation

        val (tpVal, tpCol) = when {
            rep.trustpilotRating != null -> {
                val fmt = String.format(Locale.US, "%.1f", rep.trustpilotRating)
                val revStr = if (rep.trustpilotReviewCount > 0) " (${numFmt.format(rep.trustpilotReviewCount)} reviews)" else ""
                val c = when {
                    rep.trustpilotRating >= 3.8 -> theme.accent
                    rep.trustpilotRating >= 2.5 -> theme.warning
                    else -> theme.danger
                }
                "$fmt ★$revStr · VERIFIED" to c
            }
            rep.trustpilotStatus == "NO_PROFILE" -> "No profile found" to theme.textSecondary
            else -> "Unavailable · Tap Quick Verify" to theme.textSecondary
        }

        val (trVal, trCol) = if (rep.trancoRank != null) {
            val tier = when {
                rep.trancoRank <= 100 -> "TOP 100 GLOBAL"
                rep.trancoRank <= 1_000 -> "TOP 1K GLOBAL"
                rep.trancoRank <= 10_000 -> "TOP 10K GLOBAL"
                rep.trancoRank <= 100_000 -> "TOP 100K GLOBAL"
                else -> "TOP 1M GLOBAL"
            }
            "#${numFmt.format(rep.trancoRank)} Worldwide · $tier" to blue
        } else {
            "Unranked (Outside Top 1M)" to theme.textSecondary
        }

        val (usVal, usCol) = when (rep.urlscanVerdict) {
            "MALICIOUS" -> "FLAGGED · ${rep.urlscanMaliciousCount} malicious (${rep.urlscanTotalScans} scans)" to theme.danger
            "CLEAN" -> "CLEAN · 0 malicious (${rep.urlscanTotalScans} scans)" to theme.accent
            "NO_SCANS" -> "CLEAN · 0 public scans" to theme.textSecondary
            else -> "Unavailable" to theme.textSecondary
        }

        repCard.addView(makeTableRow(ctx, "Trustpilot:", tpVal, tpCol, theme, dp, dividerBelow = true))
        repCard.addView(makeTableRow(ctx, "Tranco Rank:", trVal, trCol, theme, dp, dividerBelow = true))
        repCard.addView(makeTableRow(ctx, "urlscan.io:", usVal, usCol, theme, dp, dividerBelow = true))

        // Quick Verify 1-Tap row
        val qvRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((11 * dp).toInt(), (9 * dp).toInt(), (11 * dp).toInt(), (9 * dp).toInt())
        }
        qvRow.addView(TextView(ctx).apply {
            text = "QUICK VERIFY:"
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textTertiary)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginEnd = (8 * dp).toInt()
            }
        })
        val qvScrollRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val encRoot = Uri.encode(r.rootDomain)
        val links = listOf(
            "Trustpilot ↗" to "https://www.trustpilot.com/review/$encRoot",
            "ScamAdviser ↗" to "https://www.scamadviser.com/check-website/$encRoot",
            "VirusTotal ↗" to "https://www.virustotal.com/gui/domain/$encRoot"
        )
        links.forEachIndexed { i, (lbl, url) ->
            qvScrollRow.addView(TextView(ctx).apply {
                text = lbl
                textSize = 10f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.textPrimary)
                isClickable = true
                isFocusable = true
                setPadding((8 * dp).toInt(), (5 * dp).toInt(), (8 * dp).toInt(), (5 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 3f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
                }
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    if (i < links.lastIndex) marginEnd = (6 * dp).toInt()
                }
                setOnClickListener {
                    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                        .onFailure { Toast.makeText(ctx, "No browser found to open link", Toast.LENGTH_SHORT).show() }
                }
            })
        }
        qvRow.addView(HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = false
            addView(qvScrollRow)
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        repCard.addView(qvRow)
        box.addView(repCard)

        // 3) MULTI-ENGINE THREAT MATRIX (crisp 2-column hairline grid)
        box.addView(makeSectionLabel(ctx, "MULTI-ENGINE THREAT MATRIX", theme, dp))
        val matrixCard = makeHairlineCard(ctx, theme, dp, padDp = 0)
        val engines = r.threatMatrix
        for (rowIdx in 0 until engines.size step 2) {
            val isLastRow = (rowIdx + 2 >= engines.size)
            val row = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
            for (c in 0..1) {
                val item = engines.getOrNull(rowIdx + c)
                val cell = LinearLayout(ctx).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                }
                if (item != null) {
                    val col = when {
                        item.isFlagged -> theme.danger
                        item.status == "UNREACHABLE" -> theme.textTertiary
                        else -> theme.accent
                    }
                    cell.addView(TextView(ctx).apply {
                        text = item.engineName.substringBefore(" (")
                        textSize = 11f
                        typeface = Typeface.MONOSPACE
                        setTextColor(theme.textPrimary)
                        maxLines = 1
                        ellipsize = TextUtils.TruncateAt.END
                    })
                    cell.addView(TextView(ctx).apply {
                        text = "${item.status} · ${item.latencyMs}ms"
                        textSize = 9.5f
                        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(col)
                        setPadding(0, (2 * dp).toInt(), 0, 0)
                    })
                }
                row.addView(cell, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                if (c == 0) {
                    row.addView(View(ctx).apply { setBackgroundColor(theme.outlineSubtle) },
                        LinearLayout.LayoutParams((1 * dp).toInt().coerceAtLeast(1), ViewGroup.LayoutParams.MATCH_PARENT))
                }
            }
            matrixCard.addView(row)
            if (!isLastRow) {
                matrixCard.addView(View(ctx).apply { setBackgroundColor(theme.outlineSubtle) },
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (1 * dp).toInt().coerceAtLeast(1)))
            }
        }
        box.addView(matrixCard)

        // 4) KEY FINDINGS & TELEMETRY (4-column KPI strip separated by 1px hairlines)
        box.addView(makeSectionLabel(ctx, "KEY FINDINGS & TELEMETRY", theme, dp))
        val kpiCard = makeHairlineCard(ctx, theme, dp, padDp = 0)
        val kpiRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }

        val ageKpi = when {
            r.domainAgeDays != null && r.domainAgeDays >= 365L -> String.format(Locale.US, "%.1f yrs", r.domainAgeDays / 365.25)
            r.domainAgeDays != null -> "${r.domainAgeDays}d"
            r.crtShFirstCertDate.isNotBlank() -> r.crtShFirstCertDate.take(4)
            else -> "N/A"
        }
        val tlsKpi = when {
            !r.activeProbeUsed -> "Stealth"
            r.tlsProtocol.isNotBlank() && r.tlsExpiresDays != null -> "${r.tlsProtocol.removePrefix("TLSv")} · ${r.tlsExpiresDays}d"
            r.tlsProtocol.isNotBlank() -> r.tlsProtocol.removePrefix("TLSv")
            else -> "None"
        }
        val kpis = listOf(
            "Domain Age" to ageKpi,
            "DNS Grade" to r.dnsGrade,
            "Web Grade" to if (r.activeProbeUsed) r.webGrade else "Stealth",
            "TLS" to tlsKpi
        )
        kpis.forEachIndexed { idx, (lbl, v) ->
            val col = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding((4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt())
            }
            col.addView(TextView(ctx).apply {
                text = lbl
                textSize = 9.5f
                setTextColor(theme.textSecondary)
                maxLines = 1
            })
            col.addView(TextView(ctx).apply {
                text = v
                textSize = 11.5f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(blue)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                setPadding(0, (3 * dp).toInt(), 0, 0)
            })
            kpiRow.addView(col, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            if (idx < kpis.lastIndex) {
                kpiRow.addView(View(ctx).apply { setBackgroundColor(theme.outlineSubtle) },
                    LinearLayout.LayoutParams((1 * dp).toInt().coerceAtLeast(1), ViewGroup.LayoutParams.MATCH_PARENT))
            }
        }
        kpiCard.addView(kpiRow)
        box.addView(kpiCard)
    }

    // ==========================================================================
    // SUB-TAB 1: PHISHING, LOOKALIKE & URL ANATOMY
    // ==========================================================================
    private fun renderPhishingTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        val blue = iceBlue(theme)
        val card = makeHairlineCard(ctx, theme, dp, padDp = 12)
        card.addView(makeDossierTitle(ctx, "URL ANATOMY & PHISHING HEURISTICS", theme, dp))

        val pillRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
                bottomMargin = (10 * dp).toInt()
            }
        }
        val an = r.anatomy
        fun addSeg(label: String, color: Int) {
            if (label.isEmpty()) return
            pillRow.addView(TextView(ctx).apply {
                text = label
                textSize = 11f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(color)
                setPadding((7 * dp).toInt(), (4 * dp).toInt(), (7 * dp).toInt(), (4 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 3f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, color, 0.14f))
                    setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(color, 130))
                }
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = (4 * dp).toInt()
                }
            })
        }
        if (an.userInfo.isNotEmpty()) addSeg("${an.userInfo}@", theme.danger)
        if (an.subdomain.isNotEmpty()) addSeg(an.subdomain, if (an.subdomainDepth >= 3) theme.warning else blue)
        addSeg(an.rootLabel, if (r.lookalike != null) theme.danger else theme.textPrimary)
        if (an.tld.isNotEmpty()) addSeg(".${an.tld}", if (r.phishingScore >= 50) theme.warning else theme.accent)
        card.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(pillRow) })

        r.lookalike?.let { lk ->
            val cmpBox = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 3f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, theme.danger, 0.12f))
                    setStroke((1 * dp).toInt().coerceAtLeast(1), theme.danger)
                }
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (8 * dp).toInt()
                }
            }
            val sb = SpannableStringBuilder("Suspect:  ${r.domain}")
            val rootStart = sb.indexOf(an.rootLabel)
            if (rootStart >= 0) {
                for (i in an.rootLabel.indices) {
                    val ch = an.rootLabel[i]
                    if (ch in '0'..'9' || ch == '-') {
                        sb.setSpan(BackgroundColorSpan(ColorUtils.setAlphaComponent(theme.danger, 140)), rootStart + i, rootStart + i + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        sb.setSpan(ForegroundColorSpan(Color.WHITE), rootStart + i, rootStart + i + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }
                }
            }
            cmpBox.addView(TextView(ctx).apply { text = "LOOKALIKE MATCH · ${lk.similarityPercent}% (${lk.technique})"; textSize = 10f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(theme.danger) })
            cmpBox.addView(TextView(ctx).apply { text = sb; textSize = 11.5f; typeface = Typeface.MONOSPACE; setTextColor(theme.textPrimary) })
            cmpBox.addView(TextView(ctx).apply { text = "Official: ${lk.targetDomain} (${lk.targetBrand})"; textSize = 11f; typeface = Typeface.MONOSPACE; setTextColor(theme.accent) })
            card.addView(cmpBox)
        }

        card.addView(makeKvLine(ctx, "Punycode / IDN", if (an.isPunycode) "YES -> ${an.unicodeDomain}" else "No (pure ASCII)", theme))
        card.addView(makeKvLine(ctx, "Shannon Entropy", "${String.format(Locale.US, "%.2f", r.entropy)} (${if (r.entropy >= 3.75) "HIGH DGA RISK" else "Normal"})", theme))
        card.addView(makeKvLine(ctx, "Subdomain Depth", "${an.subdomainDepth} level(s)", theme))
        card.addView(makeKvLine(ctx, "Free Hosting", if (an.isAbusedFreeHost) "YES · ${an.abusedPlatformName}" else "No", theme))
        card.addView(makeKvLine(ctx, "URL Shortener", if (an.isShortener) "YES (destination hidden)" else "No", theme))
        if (an.suspiciousKeywords.isNotEmpty()) {
            card.addView(makeKvLine(ctx, "Trigger Terms", an.suspiciousKeywords.joinToString(", "), theme))
        }
        if (an.pathAndQuery.isNotEmpty()) {
            card.addView(makeKvLine(ctx, "Path / Query", an.pathAndQuery.take(120) + if (an.hasObfuscatedParams) " [OBFUSCATED]" else "", theme))
        }
        box.addView(card)
    }

    // ==========================================================================
    // SUB-TAB 2: DNS & MAIL AUTHENTICATION
    // ==========================================================================
    private fun renderDnsMailTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        val allChecks = r.dnsChecks + SecurityCheckItem(
            "CNAME Cloaking",
            if (r.cnameCloaked) "DETECTED" else "None detected",
            passed = !r.cnameCloaked,
            warnOnly = false
        )
        box.addView(makeEditorialChecklistCard(ctx, "DNS & MAIL AUTHENTICATION", r.dnsGrade, allChecks, theme, dp))

        if (r.cnameChain.isNotEmpty()) {
            val cCard = makeHairlineCard(ctx, theme, dp, padDp = 12)
            cCard.addView(makeDossierTitle(ctx, "CNAME RESOLUTION CHAIN" + if (r.cnameCloaked) " · CLOAKED" else "", theme, dp))
            val chain = listOf(r.domain) + r.cnameChain
            chain.forEachIndexed { idx, host ->
                val isLast = (idx == chain.lastIndex)
                val dotCol = if (r.cnameCloaked && idx > 0) theme.danger else iceBlue(theme)
                cCard.addView(makeFlowNodeRow(ctx, "${idx + 1}. $host", if (idx == 0) "QUERY" else if (r.cnameCloaked) "TRACKER" else "CNAME", dotCol, !isLast, theme, dp))
            }
            box.addView(cCard)
        }

        val recCard = makeHairlineCard(ctx, theme, dp, padDp = 12)
        recCard.addView(makeDossierTitle(ctx, "COMPLETE DNS RECORDS", theme, dp))
        recCard.addView(makeKvLine(ctx, "A (IPv4)", r.aRecords.ifEmpty { listOf("-") }.joinToString(", "), theme))
        recCard.addView(makeKvLine(ctx, "AAAA (IPv6)", r.aaaaRecords.ifEmpty { listOf("-") }.joinToString(", "), theme))
        recCard.addView(makeKvLine(ctx, "Min TTL", if (r.minTtlSec > 0) "${r.minTtlSec}s" + if (r.minTtlSec <= 60) " (FAST-FLUX)" else "" else "-", theme))
        recCard.addView(makeKvLine(ctx, "NS", r.nsRecords.ifEmpty { listOf("-") }.joinToString("\n"), theme))
        recCard.addView(makeKvLine(ctx, "MX", r.mxRecords.ifEmpty { listOf("-") }.joinToString("\n"), theme))
        recCard.addView(makeKvLine(ctx, "CAA", r.caaRecords.ifEmpty { listOf("Missing") }.joinToString("\n"), theme))
        if (r.txtRecords.isNotEmpty()) {
            recCard.addView(makeKvLine(ctx, "TXT (sample)", r.txtRecords.take(3).joinToString("\n") { it.take(100) }, theme))
        }
        box.addView(recCard)
    }

    // ==========================================================================
    // SUB-TAB 3: INFRASTRUCTURE, DOMAIN LIFECYCLE & RDAP
    // ==========================================================================
    private fun renderInfraTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        val blue = iceBlue(theme)
        val lifeCard = makeHairlineCard(ctx, theme, dp, padDp = 12)

        val hdr = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        hdr.addView(makeDossierTitle(ctx, "DOMAIN LIFECYCLE & RDAP", theme, dp).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        hdr.addView(TextView(ctx).apply {
            text = "RDAP"
            textSize = 9f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            setPadding((6 * dp).toInt(), (2 * dp).toInt(), (6 * dp).toInt(), (2 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 3f * dp
                setColor(theme.surfaceVariant)
                setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        })
        lifeCard.addView(hdr)

        // Connected 3-node horizontal timeline (Created -> Updated -> Expires)
        val isFresh = (r.domainAgeDays != null && r.domainAgeDays < 30L)
        val timelineNodes = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (10 * dp).toInt()
                bottomMargin = (4 * dp).toInt()
            }
        }
        fun makeNodeDot(col: Int): View = View(ctx).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(theme.surface)
                setStroke((1.8f * dp).toInt().coerceAtLeast(2), col)
            }
        }
        fun makeHLine(): View = View(ctx).apply { setBackgroundColor(theme.outline) }
        timelineNodes.addView(makeNodeDot(if (isFresh) theme.danger else theme.textSecondary), LinearLayout.LayoutParams((10 * dp).toInt(), (10 * dp).toInt()))
        timelineNodes.addView(makeHLine(), LinearLayout.LayoutParams(0, (1 * dp).toInt().coerceAtLeast(1), 1f))
        timelineNodes.addView(makeNodeDot(theme.textSecondary), LinearLayout.LayoutParams((10 * dp).toInt(), (10 * dp).toInt()))
        timelineNodes.addView(makeHLine(), LinearLayout.LayoutParams(0, (1 * dp).toInt().coerceAtLeast(1), 1f))
        timelineNodes.addView(makeNodeDot(theme.textSecondary), LinearLayout.LayoutParams((10 * dp).toInt(), (10 * dp).toInt()))
        lifeCard.addView(timelineNodes)

        val dateRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (10 * dp).toInt()
            }
        }
        val milestones = listOf(
            Triple("Created:", r.rdapCreated.ifBlank { "N/A" }, Gravity.START),
            Triple("Updated:", r.rdapUpdated.ifBlank { "N/A" }, Gravity.CENTER_HORIZONTAL),
            Triple("Expires:", r.rdapExpires.ifBlank { "N/A" }, Gravity.END)
        )
        milestones.forEach { (lbl, dt, grav) ->
            val col = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; gravity = grav }
            col.addView(TextView(ctx).apply { text = lbl; textSize = 9.5f; setTextColor(theme.textTertiary) })
            col.addView(TextView(ctx).apply {
                text = dt
                textSize = 10.5f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(if (lbl == "Created:" && isFresh) theme.danger else blue)
            })
            dateRow.addView(col, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        lifeCard.addView(dateRow)

        val ageTxt = r.domainAgeDays?.let { d ->
            val yrs = String.format(Locale.US, "%.1f yrs", d / 365.25)
            "${numFmt.format(d)} days ($yrs)" + if (d < 30L) " [FRESH <30D]" else ""
        } ?: "RDAP unavailable"
        if (r.rdapRegistrar.isNotBlank()) lifeCard.addView(makeKvLine(ctx, "Registrar:", r.rdapRegistrar, theme))
        lifeCard.addView(makeKvLine(ctx, "Domain Age:", ageTxt, theme))
        val crtSummary = buildString {
            append("${numFmt.format(r.crtShCertCount)} issued")
            if (r.crtShSubdomains.isNotEmpty()) append(" · ${r.crtShSubdomains.size} subdomains")
            if (r.crtShFirstCertDate.isNotBlank()) append(" · 1st: ${r.crtShFirstCertDate}")
        }
        lifeCard.addView(makeKvLine(ctx, "crt.sh Certs:", crtSummary, theme))
        if (r.rdapStatuses.isNotEmpty()) lifeCard.addView(makeKvLine(ctx, "EPP Status:", r.rdapStatuses.joinToString(", "), theme))
        if (r.crtShSubdomains.isNotEmpty()) {
            lifeCard.addView(makeKvLine(ctx, "Subdomains:", r.crtShSubdomains.take(8).joinToString(", "), theme))
        }
        box.addView(lifeCard)

        // IP & NETWORK INFRASTRUCTURE
        if (r.ipClusters.isEmpty()) {
            val c = makeHairlineCard(ctx, theme, dp, padDp = 12)
            c.addView(makeDossierTitle(ctx, "IP & NETWORK INFRASTRUCTURE", theme, dp))
            c.addView(TextView(ctx).apply {
                text = "No public IP addresses resolved (domain blocked or NXDOMAIN)."
                textSize = 11.5f
                setTextColor(theme.textSecondary)
                setPadding(0, (6 * dp).toInt(), 0, 0)
            })
            box.addView(c)
        } else {
            r.ipClusters.forEachIndexed { idx, ip ->
                val c = makeHairlineCard(ctx, theme, dp, padDp = 12)
                if (idx == 0) c.addView(makeDossierTitle(ctx, "IP & NETWORK INFRASTRUCTURE", theme, dp))
                val badgeCol = when {
                    ip.isPrivate -> theme.danger
                    ip.isProxyOrVpn -> theme.warning
                    else -> blue
                }
                val top = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        topMargin = (6 * dp).toInt()
                        bottomMargin = (6 * dp).toInt()
                    }
                }
                top.addView(TextView(ctx).apply {
                    text = ip.ip
                    textSize = 14f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(theme.textPrimary)
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        marginEnd = (8 * dp).toInt()
                    }
                })
                top.addView(TextView(ctx).apply {
                    text = ip.infraType
                    textSize = 9f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(badgeCol)
                    setPadding((7 * dp).toInt(), (3 * dp).toInt(), (7 * dp).toInt(), (3 * dp).toInt())
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.RECTANGLE
                        cornerRadius = 3f * dp
                        setColor(ColorUtils.blendARGB(theme.surface, badgeCol, 0.14f))
                        setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(badgeCol, 120))
                    }
                })
                c.addView(top)
                if (ip.asn > 0 || ip.org.isNotBlank()) c.addView(makeKvLine(ctx, "ASN:", "AS${ip.asn} · ${ip.org}", theme))
                val loc = listOf(ip.city, ip.country).filter { it.isNotBlank() }.joinToString(", ")
                if (loc.isNotBlank()) c.addView(makeKvLine(ctx, "Location:", loc, theme))
                if (ip.ptrHost.isNotBlank()) c.addView(makeKvLine(ctx, "PTR:", ip.ptrHost, theme))
                c.addView(makeKvLineColored(ctx, "Proxy/VPN:", if (ip.isProxyOrVpn) "YES (Flagged)" else "No", if (ip.isProxyOrVpn) theme.warning else theme.accent, theme))
                box.addView(c)
            }
        }
    }

    // ==========================================================================
    // SUB-TAB 4: TLS CERTIFICATE, REDIRECT CHAIN & WEB HEADERS
    // ==========================================================================
    private fun renderTlsWebTab(
        ctx: Context,
        box: LinearLayout,
        r: SiteForensicsReport,
        theme: AppThemeSpec,
        dp: Float,
        onRescanRequested: ((activeProbe: Boolean) -> Unit)?
    ) {
        val blue = iceBlue(theme)
        if (!r.activeProbeUsed) {
            val stealthCard = makeHairlineCard(ctx, theme, dp, padDp = 14)
            stealthCard.addView(makeDossierTitle(ctx, "STEALTH MODE ACTIVE · 0 PACKETS SENT", theme, dp))
            stealthCard.addView(TextView(ctx).apply {
                text = "Active HTTP, TLS certificate, redirect chain, security headers, and JS-free HTML phishing checks were skipped so the target server is not contacted.\n\nRun an Active Probe below for complete TLS & Web telemetry."
                textSize = 11.5f
                setTextColor(theme.textSecondary)
                setPadding(0, (8 * dp).toInt(), 0, (12 * dp).toInt())
            })
            val btnProbe = TextView(ctx).apply {
                text = "RUN ACTIVE PROBE NOW"
                textSize = 11f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(theme.textPrimary)
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 10f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
                }
                setOnClickListener { onRescanRequested?.invoke(true) }
            }
            stealthCard.addView(btnProbe)
            box.addView(stealthCard)
            return
        }

        // 1) TLS CERTIFICATE & REDIRECT CHAIN
        val tlsCard = makeHairlineCard(ctx, theme, dp, padDp = 12)
        tlsCard.addView(makeDossierTitle(ctx, "TLS CERTIFICATE & REDIRECT CHAIN", theme, dp))

        if (r.redirectChain.isNotEmpty()) {
            val chainBox = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, (8 * dp).toInt(), 0, (8 * dp).toInt())
            }
            r.redirectChain.forEachIndexed { idx, node ->
                val isLast = (idx == r.redirectChain.lastIndex)
                val codeCol = when {
                    node.isBlockedLocally -> theme.danger
                    !node.isHttps -> theme.warning
                    isLast -> theme.accent
                    else -> blue
                }
                val hopRow = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                hopRow.addView(TextView(ctx).apply {
                    text = node.statusCode.toString()
                    textSize = 11f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(codeCol)
                    layoutParams = LinearLayout.LayoutParams((32 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
                })
                hopRow.addView(TextView(ctx).apply {
                    text = node.url.ifBlank { "${if (node.isHttps) "https" else "http"}://${node.host}" }
                    textSize = 11f
                    typeface = Typeface.MONOSPACE
                    setTextColor(theme.textPrimary)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                })
                if (isLast) {
                    val badgeTxt = if (node.isHttps) "HTTPS" else "HTTP"
                    val badgeCol = if (node.isHttps) theme.accent else theme.warning
                    hopRow.addView(TextView(ctx).apply {
                        text = badgeTxt
                        textSize = 8.5f
                        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(badgeCol)
                        setPadding((6 * dp).toInt(), (2 * dp).toInt(), (6 * dp).toInt(), (2 * dp).toInt())
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = 3f * dp
                            setColor(ColorUtils.blendARGB(theme.surface, badgeCol, 0.14f))
                            setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(badgeCol, 130))
                        }
                        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                            marginStart = (6 * dp).toInt()
                        }
                    })
                }
                chainBox.addView(hopRow)
                if (!isLast) {
                    chainBox.addView(TextView(ctx).apply {
                        text = "↓"
                        textSize = 11f
                        typeface = Typeface.MONOSPACE
                        setTextColor(theme.textTertiary)
                        setPadding((8 * dp).toInt(), (1 * dp).toInt(), 0, (1 * dp).toInt())
                    })
                }
            }
            tlsCard.addView(chainBox)
        }

        tlsCard.addView(makeKvLine(ctx, "Protocol:", "${r.tlsProtocol.ifBlank { "?" }} · ${r.tlsCipher.ifBlank { "-" }}", theme))
        tlsCard.addView(makeKvLine(ctx, "Issuer:", r.tlsIssuer.ifBlank { "-" }, theme))
        val expStr = buildString {
            append(r.tlsExpiresDays?.let { "$it days" } ?: "Unknown")
            append(" · ${r.tlsSanCount} SANs")
        }
        tlsCard.addView(makeKvLine(ctx, "Expires:", expStr, theme))
        if (r.serverBanner.isNotBlank()) tlsCard.addView(makeKvLine(ctx, "Server:", r.serverBanner, theme))
        val metaFiles = listOfNotNull(
            r.hasRobotsTxt?.let { "robots.txt=${if (it) "YES" else "NO"}" },
            r.hasSecurityTxt?.let { "security.txt=${if (it) "YES" else "NO"}" }
        ).joinToString(" · ")
        if (metaFiles.isNotBlank()) tlsCard.addView(makeKvLine(ctx, "Metadata:", metaFiles, theme))
        box.addView(tlsCard)

        // 2) HTTP SECURITY HEADERS
        box.addView(makeEditorialChecklistCard(ctx, "HTTP SECURITY HEADERS", r.webGrade, r.webHeaderChecks, theme, dp))

        // 3) PASSIVE HTML PHISHING SCAN
        val htmlCard = makeHairlineCard(ctx, theme, dp, padDp = 12)
        htmlCard.addView(makeDossierTitle(ctx, "PASSIVE HTML PHISHING SCAN (NO JS)", theme, dp))
        htmlCard.addView(makeKvLine(ctx, "Page <title>:", r.htmlTitle.ifBlank { "(none)" }, theme))
        if (r.htmlTitleBrandMismatch.isNotBlank()) {
            htmlCard.addView(makeKvLineColored(ctx, "Brand Mismatch:", r.htmlTitleBrandMismatch, theme.danger, theme))
        }
        htmlCard.addView(makeKvLineColored(ctx, "Password Form:", if (r.htmlHasPasswordForm) "DETECTED" else "No", if (r.htmlHasPasswordForm) theme.warning else theme.accent, theme))
        htmlCard.addView(makeKvLineColored(ctx, "Card / Banking:", if (r.htmlHasCardForm) "DETECTED" else "No", if (r.htmlHasCardForm) theme.danger else theme.accent, theme))
        htmlCard.addView(makeKvLine(ctx, "Exfil Hooks:", r.htmlExfilTargets.ifEmpty { listOf("None detected") }.joinToString(", "), theme))
        box.addView(htmlCard)
    }

    // ==========================================================================
    // SHARED EDITORIAL BUILDING BLOCKS
    // ==========================================================================
    private fun makeEditorialChecklistCard(
        ctx: Context,
        title: String,
        grade: String,
        checks: List<SecurityCheckItem>,
        theme: AppThemeSpec,
        dp: Float
    ): LinearLayout {
        val blue = iceBlue(theme)
        val card = makeHairlineCard(ctx, theme, dp, padDp = 12)
        val hdr = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (8 * dp).toInt()
            }
        }
        hdr.addView(makeDossierTitle(ctx, title, theme, dp).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        val gradeCol = when {
            grade.startsWith("A") || grade == "B" -> blue
            grade == "C" -> theme.warning
            else -> theme.danger
        }
        hdr.addView(TextView(ctx).apply {
            text = grade
            textSize = 12.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(gradeCol)
            gravity = Gravity.CENTER
            setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 3f * dp
                setColor(ColorUtils.blendARGB(theme.surface, gradeCol, 0.14f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(gradeCol, 130))
            }
        })
        card.addView(hdr)

        checks.forEach { item ->
            val col = when {
                item.passed -> theme.accent
                item.warnOnly -> theme.warning
                else -> theme.danger
            }
            val icon = if (item.passed) "✓" else if (item.warnOnly) "!" else "✕"
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, (3.5f * dp).toInt(), 0, (3.5f * dp).toInt())
            }
            row.addView(TextView(ctx).apply {
                text = icon
                textSize = 11f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(col)
                layoutParams = LinearLayout.LayoutParams((18 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
            })
            row.addView(TextView(ctx).apply {
                text = "${item.label}:"
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.textSecondary)
                layoutParams = LinearLayout.LayoutParams((108 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
            })
            row.addView(TextView(ctx).apply {
                text = item.statusText
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.textPrimary)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
            card.addView(row)
        }
        return card
    }

    private fun makeStackedMicroBar(
        ctx: Context,
        label: String,
        pct: Int,
        barColor: Int,
        theme: AppThemeSpec,
        dp: Float,
        bottomGap: Boolean = true
    ): LinearLayout {
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                if (bottomGap) bottomMargin = (5 * dp).toInt()
            }
        }
        val topRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        topRow.addView(TextView(ctx).apply {
            text = label
            textSize = 9.5f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textSecondary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        topRow.addView(TextView(ctx).apply {
            text = "$pct%"
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(if (pct > 0) barColor else theme.textSecondary)
        })
        box.addView(topRow)

        val track = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 2f * dp
                setColor(theme.surfaceVariant)
            }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (4.5f * dp).toInt().coerceAtLeast(4)).apply {
                topMargin = (2.5f * dp).toInt()
            }
        }
        val fillW = pct.coerceIn(0, 100).toFloat()
        if (fillW > 0f) {
            val drawW = fillW.coerceAtLeast(3f)
            track.addView(View(ctx).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 2f * dp
                    setColor(barColor)
                }
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, drawW))
            if (drawW < 100f) {
                track.addView(View(ctx), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 100f - drawW))
            }
        }
        box.addView(track)
        return box
    }

    private fun makeTableRow(
        ctx: Context,
        key: String,
        value: String,
        valueColor: Int,
        theme: AppThemeSpec,
        dp: Float,
        dividerBelow: Boolean
    ): LinearLayout {
        val wrapper = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((11 * dp).toInt(), (8.5f * dp).toInt(), (11 * dp).toInt(), (8.5f * dp).toInt())
        }
        row.addView(TextView(ctx).apply {
            text = key
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textSecondary)
            layoutParams = LinearLayout.LayoutParams((104 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        })
        row.addView(TextView(ctx).apply {
            text = value
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(valueColor)
            gravity = Gravity.END
            setTextIsSelectable(true)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        wrapper.addView(row)
        if (dividerBelow) {
            wrapper.addView(View(ctx).apply { setBackgroundColor(theme.outlineSubtle) },
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (1 * dp).toInt().coerceAtLeast(1)))
        }
        return wrapper
    }

    private fun makeFlowNodeRow(
        ctx: Context,
        title: String,
        badge: String,
        color: Int,
        drawConnectorBelow: Boolean,
        theme: AppThemeSpec,
        dp: Float
    ): LinearLayout {
        val outer = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val spine = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding((4 * dp).toInt(), (6 * dp).toInt(), (10 * dp).toInt(), 0)
        }
        spine.addView(View(ctx).apply {
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color) }
        }, LinearLayout.LayoutParams((8 * dp).toInt(), (8 * dp).toInt()))
        if (drawConnectorBelow) {
            spine.addView(View(ctx).apply { setBackgroundColor(theme.outline) },
                LinearLayout.LayoutParams((1.5f * dp).toInt().coerceAtLeast(1), (18 * dp).toInt()).apply { topMargin = (2 * dp).toInt() })
        }

        val info = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((4 * dp).toInt(), (5 * dp).toInt(), (4 * dp).toInt(), (5 * dp).toInt())
        }
        info.addView(TextView(ctx).apply {
            text = title; textSize = 11f; typeface = Typeface.MONOSPACE; setTextColor(theme.textPrimary)
            maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        info.addView(TextView(ctx).apply {
            text = badge; textSize = 9f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(color)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = (6 * dp).toInt() }
        })

        outer.addView(spine, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        outer.addView(info, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        return outer
    }

    private fun makeHairlineCard(ctx: Context, theme: AppThemeSpec, dp: Float, padDp: Int): LinearLayout {
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val p = (padDp * dp).toInt()
            setPadding(p, p, p, p)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else theme.cardCornerDp * dp
                setColor(theme.surface)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (10 * dp).toInt()
            }
        }
    }

    private fun makeSectionLabel(ctx: Context, text: String, theme: AppThemeSpec, dp: Float): TextView {
        return TextView(ctx).apply {
            this.text = text
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textTertiary)
            setPadding((2 * dp).toInt(), (2 * dp).toInt(), 0, (5 * dp).toInt())
        }
    }

    private fun makeDossierTitle(ctx: Context, text: String, theme: AppThemeSpec, dp: Float): TextView {
        return TextView(ctx).apply {
            this.text = text
            textSize = 10.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            setPadding(0, 0, 0, (4 * dp).toInt())
        }
    }

    private fun makeKvLine(ctx: Context, key: String, value: String, theme: AppThemeSpec): LinearLayout =
        makeKvLineColored(ctx, key, value, theme.textPrimary, theme)

    private fun makeKvLineColored(ctx: Context, key: String, value: String, valueColor: Int, theme: AppThemeSpec): LinearLayout {
        val dp = ctx.resources.displayMetrics.density
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, (3.5f * dp).toInt(), 0, (2 * dp).toInt())
            addView(TextView(ctx).apply {
                text = key
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.textTertiary)
                layoutParams = LinearLayout.LayoutParams((108 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
            })
            addView(TextView(ctx).apply {
                text = value
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(valueColor)
                setTextIsSelectable(true)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
        }
    }

    private fun colorForSafety(safety: Int, theme: AppThemeSpec): Int = when {
        safety >= 85 -> theme.accent
        safety >= 65 -> ColorUtils.blendARGB(theme.accent, theme.warning, 0.45f)
        safety >= 40 -> theme.warning
        else -> theme.danger
    }

    private fun colorForRisk(score: Int, theme: AppThemeSpec): Int = when {
        score >= 70 -> theme.danger
        score >= 40 -> theme.warning
        score >= 20 -> ColorUtils.blendARGB(theme.accent, theme.warning, 0.55f)
        else -> theme.accent
    }
}
