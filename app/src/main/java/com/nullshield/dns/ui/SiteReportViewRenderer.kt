package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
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
import com.nullshield.dns.ui.widget.TimelineSpineView
import java.util.Locale

object SiteReportViewRenderer {

    fun renderInto(
        context: Context,
        container: LinearLayout,
        app: NullShieldApp,
        report: SiteForensicsReport,
        theme: AppThemeSpec,
        onRescanRequested: ((activeProbe: Boolean) -> Unit)? = null
    ) {
        val dp = context.resources.displayMetrics.density
        container.removeAllViews()

        // ======================================================================
        // 1. HERO CARD: Radial Risk Gauge + Risk Tier + 3 Sub-Meters (#1)
        // ======================================================================
        val heroCard = if (theme.isEditorial) {
            LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((4 * dp).toInt(), (8 * dp).toInt(), (4 * dp).toInt(), (12 * dp).toInt())
                background = ThemeStyler.editorialRowDividerDrawable(context, theme)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (8 * dp).toInt()
                }
            }
        } else makeCard(context, theme, dp)
        val heroTop = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val gauge = RiskGaugeView(context).apply {
            setSafety(report.safetyScore, theme)
        }
        val tierColor = colorForSafety(report.safetyScore, theme)
        val heroRight = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((12 * dp).toInt(), 0, 0, 0)
        }
        val tvTier = TextView(context).apply {
            text = report.riskTier.label
            textSize = 16.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(tierColor)
        }
        val tvTarget = TextView(context).apply {
            text = report.domain
            textSize = 12.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.MIDDLE
        }
        val modeText = if (report.activeProbeUsed) "ACTIVE PROBE · HTTP/TLS/HTML" else "STEALTH MODE · 0 PACKETS TO TARGET"
        val modeColor = if (report.activeProbeUsed) theme.warning else theme.info
        val tvModeBadge = TextView(context).apply {
            text = modeText
            textSize = 9f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(modeColor)
            setPadding((7 * dp).toInt(), (3 * dp).toInt(), (7 * dp).toInt(), (3 * dp).toInt())
            background = ThemeStyler.pillDrawable(context, theme, ColorUtils.blendARGB(theme.surface, modeColor, 0.14f), modeColor)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (5 * dp).toInt()
            }
        }
        heroRight.addView(tvTier)
        heroRight.addView(tvTarget)
        heroRight.addView(tvModeBadge)

        heroTop.addView(gauge, LinearLayout.LayoutParams((114 * dp).toInt(), (82 * dp).toInt()))
        heroTop.addView(heroRight, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        heroCard.addView(heroTop)

        // 3 Sub-Meter Bars (Phishing / Malware / Trust & Infra)
        val subMetersRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (10 * dp).toInt()
            }
        }
        subMetersRow.addView(makeSubMeter(context, "Phishing", report.phishingScore, theme, dp), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = (6 * dp).toInt() })
        subMetersRow.addView(makeSubMeter(context, "Malware", report.malwareScore, theme, dp), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = (6 * dp).toInt() })
        subMetersRow.addView(makeSubMeter(context, "Infra Risk", report.trustInfraScore, theme, dp), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        heroCard.addView(subMetersRow)

        // Diff banner if re-scanned
        if (report.diffNotes.isNotEmpty()) {
            val tvDiff = TextView(context).apply {
                text = "DIFF: " + report.diffNotes.joinToString(" · ")
                textSize = 10f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.info)
                setPadding((8 * dp).toInt(), (6 * dp).toInt(), (8 * dp).toInt(), (6 * dp).toInt())
                background = ThemeStyler.pillDrawable(context, theme, ColorUtils.blendARGB(theme.surface, theme.info, 0.12f), theme.info)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = (8 * dp).toInt()
                }
            }
            heroCard.addView(tvDiff)
        }

        container.addView(heroCard)

        // ======================================================================
        // 2. RED FLAGS CARDS with Colored Left Severity Bar (#2)
        // ======================================================================
        var selectedTabIndex = 0
        val tabContentBox = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
            }
        }
        val tabChipViews = ArrayList<TextView>(5)
        lateinit var switchSubTab: (Int) -> Unit

        if (report.redFlags.isNotEmpty()) {
            if (theme.isEditorial) {
                val flagsHdrRow = LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding((2 * dp).toInt(), (2 * dp).toInt(), (2 * dp).toInt(), (6 * dp).toInt())
                }
                flagsHdrRow.addView(TextView(context).apply {
                    text = "${report.redFlags.size} RED FLAGS FOUND"
                    textSize = 10.5f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(theme.textPrimary)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                })
                flagsHdrRow.addView(TextView(context).apply {
                    text = "SWIPE ›"
                    textSize = 10f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(theme.accentSecondary)
                })
                container.addView(flagsHdrRow)

                val cardW = (context.resources.displayMetrics.widthPixels * 0.78f).toInt()
                val carouselRow = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
                report.redFlags.take(6).forEach { flag ->
                    val sevColor = when (flag.severity) {
                        RiskSeverity.CRITICAL -> theme.danger
                        RiskSeverity.WARN -> theme.warning
                        RiskSeverity.INFO -> theme.info
                    }
                    val code = when (flag.tabIndex) {
                        1 -> "PH"
                        2 -> "DN"
                        3 -> "IN"
                        4 -> "TL"
                        else -> "CR"
                    }
                    val card = LinearLayout(context).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        isClickable = true
                        isFocusable = true
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = 3f * dp
                            setColor(theme.surfaceVariant)
                            setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
                        }
                        layoutParams = LinearLayout.LayoutParams(cardW, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                            marginEnd = (8 * dp).toInt()
                        }
                        setOnClickListener { switchSubTab(flag.tabIndex) }
                    }
                    val bar = View(context).apply { setBackgroundColor(sevColor) }
                    val circle = TextView(context).apply {
                        text = code
                        textSize = 9.5f
                        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(if (ColorUtils.calculateLuminance(sevColor) > 0.5) Color.BLACK else Color.WHITE)
                        gravity = Gravity.CENTER
                        background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(sevColor) }
                    }
                    val txtCol = LinearLayout(context).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding((9 * dp).toInt(), (9 * dp).toInt(), (10 * dp).toInt(), (9 * dp).toInt())
                    }
                    txtCol.addView(TextView(context).apply {
                        text = flag.title; textSize = 12f; setTypeface(typeface, Typeface.BOLD); setTextColor(theme.textPrimary)
                        maxLines = 1; ellipsize = TextUtils.TruncateAt.END
                    })
                    txtCol.addView(TextView(context).apply {
                        text = flag.detail; textSize = 10.5f; setTextColor(theme.textSecondary)
                        maxLines = 2; ellipsize = TextUtils.TruncateAt.END
                    })
                    card.addView(bar, LinearLayout.LayoutParams((3 * dp).toInt(), ViewGroup.LayoutParams.MATCH_PARENT))
                    card.addView(circle, LinearLayout.LayoutParams((28 * dp).toInt(), (28 * dp).toInt()).apply { marginStart = (9 * dp).toInt() })
                    card.addView(txtCol, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    carouselRow.addView(card)
                }
                val peekScroll = HorizontalScrollView(context).apply {
                    isHorizontalScrollBarEnabled = false
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        bottomMargin = (8 * dp).toInt()
                    }
                    addView(carouselRow)
                }
                container.addView(peekScroll)
            } else {
                val flagsHdr = makeSectionLabel(context, "RED FLAGS (${report.redFlags.size})", theme, dp)
                container.addView(flagsHdr)
                report.redFlags.take(5).forEach { flag ->
                    val sevColor = when (flag.severity) {
                        RiskSeverity.CRITICAL -> theme.danger
                        RiskSeverity.WARN -> theme.warning
                        RiskSeverity.INFO -> theme.info
                    }
                    val row = LinearLayout(context).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        isClickable = true
                        isFocusable = true
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = if (theme.isEditorial) 3f * dp else 11f * dp
                            setColor(ColorUtils.blendARGB(theme.surface, sevColor, if (theme.isLight) 0.08f else 0.14f))
                            setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(sevColor, 130))
                        }
                        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                            bottomMargin = (6 * dp).toInt()
                        }
                        setOnClickListener { switchSubTab(flag.tabIndex) }
                    }
                    val bar = View(context).apply {
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadii = floatArrayOf(11f * dp, 11f * dp, 0f, 0f, 0f, 0f, 11f * dp, 11f * dp)
                            setColor(sevColor)
                        }
                    }
                    val textCol = LinearLayout(context).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                    }
                    val tvFTitle = TextView(context).apply {
                        text = flag.title
                        textSize = 12f
                        setTypeface(typeface, Typeface.BOLD)
                        setTextColor(sevColor)
                    }
                    val tvFDetail = TextView(context).apply {
                        text = flag.detail
                        textSize = 10.5f
                        setTextColor(theme.textSecondary)
                    }
                    textCol.addView(tvFTitle)
                    textCol.addView(tvFDetail)
                    row.addView(bar, LinearLayout.LayoutParams((4 * dp).toInt(), ViewGroup.LayoutParams.MATCH_PARENT))
                    row.addView(textCol, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    container.addView(row)
                }
            }
        }

        // ======================================================================
        // 3. 5 SUB-TABS WITH ALERT COUNT BADGES (#4)
        // ======================================================================
        val tabTitles = listOf("Overview", "Phishing", "DNS & Mail", "Infra & WHOIS", "TLS & Web")
        val tabsRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val tabsScroll = HorizontalScrollView(context).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
            }
            addView(tabsRow)
        }

        switchSubTab = { idx ->
            selectedTabIndex = idx.coerceIn(0, 4)
            tabChipViews.forEachIndexed { i, tv ->
                val active = (i == selectedTabIndex)
                val alerts = report.alertCountForTab(i)
                val baseLabel = tabTitles[i]
                tv.text = if (alerts > 0) "$baseLabel · $alerts" else baseLabel
                if (theme.isEditorial) {
                    tv.background = ThemeStyler.editorialTabDrawable(context, theme, active)
                    tv.setTextColor(when {
                        active -> theme.textPrimary
                        alerts > 0 -> theme.danger
                        else -> theme.textSecondary
                    })
                } else {
                    val stroke = when {
                        active -> theme.accent
                        alerts > 0 -> theme.danger
                        else -> theme.outline
                    }
                    val fill = if (active) ColorUtils.blendARGB(theme.surface, theme.accent, 0.22f) else theme.surface
                    tv.background = ThemeStyler.pillDrawable(context, theme, fill, stroke)
                    tv.setTextColor(when {
                        active -> theme.accent
                        alerts > 0 -> theme.danger
                        else -> theme.textSecondary
                    })
                }
            }
            tabContentBox.removeAllViews()
            when (selectedTabIndex) {
                0 -> renderOverviewTab(context, tabContentBox, report, theme, dp)
                1 -> renderPhishingTab(context, tabContentBox, report, theme, dp)
                2 -> renderDnsMailTab(context, tabContentBox, report, theme, dp)
                3 -> renderInfraWhoisTab(context, tabContentBox, report, theme, dp)
                4 -> renderTlsWebTab(context, tabContentBox, report, theme, dp, onRescanRequested)
            }
        }

        tabTitles.forEachIndexed { idx, label ->
            val chip = TextView(context).apply {
                text = label
                textSize = 11f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                isClickable = true
                isFocusable = true
                setPadding((11 * dp).toInt(), (7 * dp).toInt(), (11 * dp).toInt(), (7 * dp).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = (6 * dp).toInt()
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
        // 4. BOTTOM ACTION BAR (#10): BLOCK * / ALLOW / TEMP 15m / PIN / RE-SCAN / EXPORT
        // ======================================================================
        val actionCard = makeCard(context, theme, dp).apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (10 * dp).toInt()
            }
        }
        val row1 = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
        }
        val row2 = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (6 * dp).toInt()
            }
        }

        fun makeActBtn(label: String, color: Int, onClick: () -> Unit): TextView = TextView(context).apply {
            text = label
            textSize = 10f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(color)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((6 * dp).toInt(), (9 * dp).toInt(), (6 * dp).toInt(), (9 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else 10f * dp
                setColor(if (theme.isEditorial) theme.surfaceVariant else ColorUtils.blendARGB(theme.surface, color, 0.14f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), if (theme.isEditorial) theme.outline else color)
            }
            setOnClickListener { onClick() }
        }

        val lpBtn = { isLast: Boolean ->
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (!isLast) marginEnd = (5 * dp).toInt()
            }
        }

        row1.addView(makeActBtn("BLOCK *", theme.danger) {
            app.domainEngine.removeTemporaryAllow(report.rootDomain, includeSubdomains = true)
            app.configStore.addBlacklist(report.rootDomain, includeSubdomains = true, note = "Blocked from Site Analysis")
            app.activityLog.reclassifyDomain(report.rootDomain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, true)
            Toast.makeText(context, "Blocked *.${report.rootDomain}", Toast.LENGTH_SHORT).show()
        }, lpBtn(false))

        row1.addView(makeActBtn("ALLOW", theme.accent) {
            app.configStore.addWhitelist(report.domain, includeSubdomains = false, note = "Allowed from Site Analysis")
            app.activityLog.reclassifyDomain(report.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, false)
            Toast.makeText(context, "Allowed ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lpBtn(false))

        row1.addView(makeActBtn("TEMP 15m", theme.warning) {
            app.domainEngine.addTemporaryAllow(report.domain, 15)
            app.dnsCache.clear()
            app.activityLog.reclassifyDomain(report.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, false)
            Toast.makeText(context, "Temporarily allowed (15m): ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lpBtn(false))

        val isPinned = report.domain in app.configStore.current.watchlistDomains
        row1.addView(makeActBtn(if (isPinned) "UNPIN" else "PIN ★", theme.info) {
            val added = app.configStore.toggleWatchlistDomain(report.domain)
            Toast.makeText(context, if (added) "Pinned ${report.domain}" else "Unpinned ${report.domain}", Toast.LENGTH_SHORT).show()
        }, lpBtn(true))

        row2.addView(makeActBtn("RE-SCAN / DIFF", theme.accent) {
            onRescanRequested?.invoke(report.activeProbeUsed)
        }, lpBtn(false))

        row2.addView(makeActBtn("COPY MD", theme.textPrimary) {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("nullshield_forensics", report.toMarkdownReport()))
            Toast.makeText(context, "Markdown report copied", Toast.LENGTH_SHORT).show()
        }, lpBtn(false))

        row2.addView(makeActBtn("EXPORT", theme.info) {
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "NullShield Forensics · ${report.domain} (Safety ${report.safetyScore}/100)")
                putExtra(Intent.EXTRA_TEXT, report.toMarkdownReport())
            }
            runCatching { context.startActivity(Intent.createChooser(share, "Share Forensics Report")) }
        }, lpBtn(true))

        actionCard.addView(row1)
        actionCard.addView(row2)
        container.addView(actionCard)
    }

    // ==========================================================================
    // SUB-TAB 0: OVERVIEW (2x2 Threat Matrix #6 + Lookalike Preview #5 + Quick Summary)
    // ==========================================================================
    private fun renderOverviewTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        // 2x2 Threat Intelligence Matrix (#6)
        box.addView(makeSectionLabel(ctx, "2×2 THREAT INTELLIGENCE MATRIX", theme, dp))
        val grid = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val engines = r.threatMatrix
        for (rowIdx in 0 until engines.size step 2) {
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (6 * dp).toInt()
                }
            }
            for (c in 0..1) {
                val item = engines.getOrNull(rowIdx + c) ?: continue
                val col = when {
                    item.isFlagged -> theme.danger
                    item.status == "UNREACHABLE" -> theme.textTertiary
                    else -> theme.accent
                }
                val cell = LinearLayout(ctx).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding((10 * dp).toInt(), (9 * dp).toInt(), (10 * dp).toInt(), (9 * dp).toInt())
                    background = if (theme.isEditorial) {
                        GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = 2f * dp
                            setColor(theme.surface)
                            setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
                        }
                    } else {
                        GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = 12f * dp
                            setColor(ColorUtils.blendARGB(theme.surface, col, if (theme.isLight) 0.06f else 0.12f))
                            setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(col, 145))
                        }
                    }
                }
                val tvName = TextView(ctx).apply {
                    text = item.engineName.substringBefore(" (")
                    textSize = 11f
                    setTypeface(typeface, Typeface.BOLD)
                    setTextColor(theme.textPrimary)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                val tvStat = TextView(ctx).apply {
                    text = "${item.status} (${item.latencyMs}ms)"
                    textSize = 10f
                    typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(col)
                }
                cell.addView(tvName)
                cell.addView(tvStat)
                if (item.detail.isNotBlank()) {
                    cell.addView(TextView(ctx).apply {
                        text = item.detail
                        textSize = 9.5f
                        setTextColor(theme.textSecondary)
                        maxLines = 1
                        ellipsize = TextUtils.TruncateAt.END
                    })
                }
                row.addView(cell, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (c == 0) marginEnd = (6 * dp).toInt()
                })
            }
            grid.addView(row)
        }
        box.addView(grid)

        // Quick Snapshot Card
        val snap = makeCard(ctx, theme, dp)
        snap.addView(makeKvLine(ctx, "Local Verdict", "${r.localAction} (${r.localLatencyMicros} µs) · ${r.localSourceName.ifBlank { r.localRuleDetail }}", theme))
        snap.addView(makeKvLine(ctx, "Domain Age", r.domainAgeDays?.let { "${it} days (${r.rdapCreated})" } ?: (if (r.crtShFirstCertDate.isNotBlank()) "First cert: ${r.crtShFirstCertDate}" else "Unknown"), theme))
        snap.addView(makeKvLine(ctx, "DNS & Mail Grade", "${r.dnsGrade} · DNSSEC=${if (r.dnssecValid) "ON" else "OFF"} · DMARC=${r.dmarcSummary}", theme))
        snap.addView(makeKvLine(ctx, "TLS & Web Grade", if (r.activeProbeUsed) "${r.webGrade} · ${r.tlsProtocol} (${r.tlsIssuer})" else "Stealth Mode (tap TLS & Web for Active Probe)", theme))
        if (r.ipClusters.isNotEmpty()) {
            val ip0 = r.ipClusters.first()
            snap.addView(makeKvLine(ctx, "Primary Server", "${ip0.ip} · AS${ip0.asn} ${ip0.org} (${ip0.country})", theme))
        }
        box.addView(snap)
    }

    // ==========================================================================
    // SUB-TAB 1: PHISHING, LOOKALIKE & URL ANATOMY (#5)
    // ==========================================================================
    private fun renderPhishingTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        val card = makeCard(ctx, theme, dp)
        card.addView(makeCardTitle(ctx, "Visual URL Anatomy", theme))

        // Segmented URL Pills
        val pillRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (6 * dp).toInt()
                bottomMargin = (8 * dp).toInt()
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
                background = ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, color, 0.16f), color)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = (4 * dp).toInt()
                }
            })
        }
        if (an.userInfo.isNotEmpty()) addSeg("${an.userInfo}@", theme.danger)
        if (an.subdomain.isNotEmpty()) addSeg(an.subdomain, if (an.subdomainDepth >= 3) theme.warning else theme.info)
        addSeg(an.rootLabel, if (r.lookalike != null) theme.danger else theme.textPrimary)
        if (an.tld.isNotEmpty()) addSeg(".${an.tld}", if (r.phishingScore >= 50) theme.warning else theme.accent)
        val segScroll = HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(pillRow) }
        card.addView(segScroll)

        // Lookalike Side-by-Side Highlight
        r.lookalike?.let { lk ->
            val cmpBox = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 10f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, theme.danger, 0.16f))
                    setStroke((1 * dp).toInt().coerceAtLeast(1), theme.danger)
                }
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (8 * dp).toInt()
                }
            }
            val sb = SpannableStringBuilder("Suspect: ${r.domain}")
            // Highlight digits or hyphens inside root label that mimic letters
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
            cmpBox.addView(TextView(ctx).apply { text = "LOOKALIKE MATCH · ${lk.similarityPercent}% (${lk.technique})"; textSize = 10.5f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(theme.danger) })
            cmpBox.addView(TextView(ctx).apply { text = sb; textSize = 12f; typeface = Typeface.MONOSPACE; setTextColor(theme.textPrimary) })
            cmpBox.addView(TextView(ctx).apply { text = "Official: ${lk.targetDomain} (${lk.targetBrand})"; textSize = 11.5f; typeface = Typeface.MONOSPACE; setTextColor(theme.accent) })
            card.addView(cmpBox)
        }

        card.addView(makeKvLine(ctx, "Punycode / IDN", if (an.isPunycode) "YES -> ${an.unicodeDomain}" else "No (pure ASCII)", theme))
        card.addView(makeKvLine(ctx, "Shannon Entropy", "${String.format(Locale.US, "%.2f", r.entropy)} (${if (r.entropy >= 3.75) "HIGH DGA RISK" else "Normal"})", theme))
        card.addView(makeKvLine(ctx, "Subdomain Depth", "${an.subdomainDepth} level(s)", theme))
        card.addView(makeKvLine(ctx, "Free Hosting / Tunnel", if (an.isAbusedFreeHost) "YES · ${an.abusedPlatformName}" else "No", theme))
        card.addView(makeKvLine(ctx, "URL Shortener", if (an.isShortener) "YES (destination hidden)" else "No", theme))
        if (an.suspiciousKeywords.isNotEmpty()) {
            card.addView(makeKvLine(ctx, "Trigger Keywords", an.suspiciousKeywords.joinToString(", "), theme))
        }
        if (an.pathAndQuery.isNotEmpty()) {
            card.addView(makeKvLine(ctx, "Path / Query", an.pathAndQuery.take(120) + if (an.hasObfuscatedParams) " [OBFUSCATED]" else "", theme))
        }
        box.addView(card)
    }

    // ==========================================================================
    // SUB-TAB 2: DNS, DNSSEC & EMAIL AUTH (#7 Grade + 2-Col Matrix + CNAME Flow)
    // ==========================================================================
    private fun renderDnsMailTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        box.addView(makeGradeAndCheckMatrixCard(ctx, "DNSSEC & Email Auth Matrix", r.dnsGrade, r.dnsChecks, theme, dp))

        // CNAME Chain visual flow if present (#8)
        if (r.cnameChain.isNotEmpty()) {
            val cCard = makeCard(ctx, theme, dp)
            cCard.addView(makeCardTitle(ctx, "CNAME Resolution Chain" + if (r.cnameCloaked) " · CLOAKED!" else "", theme))
            val chain = listOf(r.domain) + r.cnameChain
            chain.forEachIndexed { idx, host ->
                val isLast = (idx == chain.lastIndex)
                val dotCol = if (r.cnameCloaked && idx > 0) theme.danger else theme.info
                cCard.addView(makeFlowNodeRow(ctx, "${idx + 1}. $host", if (idx == 0) "QUERY" else if (r.cnameCloaked) "TRACKER CNAME" else "CNAME", dotCol, !isLast, theme, dp))
            }
            box.addView(cCard)
        }

        val recCard = makeCard(ctx, theme, dp)
        recCard.addView(makeCardTitle(ctx, "Complete DNS Records", theme))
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
    // SUB-TAB 3: INFRASTRUCTURE, WHOIS/RDAP, CRT.SH & LIFECYCLE TIMELINE (#9)
    // ==========================================================================
    private fun renderInfraWhoisTab(ctx: Context, box: LinearLayout, r: SiteForensicsReport, theme: AppThemeSpec, dp: Float) {
        // Domain Lifecycle Timeline (#9)
        val lifeCard = makeCard(ctx, theme, dp)
        lifeCard.addView(makeCardTitle(ctx, "Domain Lifecycle Timeline", theme))

        val isFresh = (r.domainAgeDays != null && r.domainAgeDays < 30L)
        val barColor = if (isFresh) theme.danger else theme.accent
        val timelineBar = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
                bottomMargin = (8 * dp).toInt()
            }
        }
        val milestones = listOf(
            "Created" to (r.rdapCreated.ifBlank { "?" }),
            "1st Cert" to (r.crtShFirstCertDate.ifBlank { "?" }),
            "Updated" to (r.rdapUpdated.ifBlank { "?" }),
            "Expires" to (r.rdapExpires.ifBlank { "?" })
        )
        milestones.forEachIndexed { idx, (lbl, dt) ->
            val col = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
            }
            val dot = View(ctx).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(if (idx == 0 && isFresh) theme.danger else barColor)
                }
            }
            col.addView(dot, LinearLayout.LayoutParams((9 * dp).toInt(), (9 * dp).toInt()))
            col.addView(TextView(ctx).apply { text = lbl; textSize = 9f; setTextColor(theme.textTertiary); setPadding(0, (3 * dp).toInt(), 0, 0) })
            col.addView(TextView(ctx).apply { text = dt; textSize = 9.5f; typeface = Typeface.MONOSPACE; setTextColor(theme.textPrimary) })
            timelineBar.addView(col, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        lifeCard.addView(timelineBar)

        lifeCard.addView(makeKvLine(ctx, "Age", r.domainAgeDays?.let { "$it days" + if (it < 30L) " [FRESH <30D]" else "" } ?: "RDAP unavailable", theme))
        if (r.rdapRegistrar.isNotBlank()) lifeCard.addView(makeKvLine(ctx, "Registrar", r.rdapRegistrar, theme))
        if (r.rdapStatuses.isNotEmpty()) lifeCard.addView(makeKvLine(ctx, "EPP Status", r.rdapStatuses.joinToString(", "), theme))
        lifeCard.addView(makeKvLine(ctx, "crt.sh Certs", "${r.crtShCertCount} historical cert(s)", theme))
        if (r.crtShSubdomains.isNotEmpty()) {
            lifeCard.addView(makeKvLine(ctx, "CT Subdomains", r.crtShSubdomains.take(8).joinToString(", "), theme))
        }
        box.addView(lifeCard)

        // IP Clustering Cards
        box.addView(makeSectionLabel(ctx, "IP CLUSTERS & GEOLOCATION (${r.ipClusters.size})", theme, dp))
        if (r.ipClusters.isEmpty()) {
            val c = makeCard(ctx, theme, dp)
            c.addView(TextView(ctx).apply { text = "No public IP addresses resolved (domain blocked or NXDOMAIN)."; textSize = 12f; setTextColor(theme.textSecondary) })
            box.addView(c)
        } else {
            r.ipClusters.forEach { ip ->
                val c = makeCard(ctx, theme, dp)
                val badgeCol = when {
                    ip.isPrivate -> theme.danger
                    ip.isProxyOrVpn -> theme.warning
                    else -> theme.info
                }
                val top = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
                top.addView(TextView(ctx).apply {
                    text = ip.ip; textSize = 13f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(theme.textPrimary)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                })
                top.addView(TextView(ctx).apply {
                    text = ip.infraType; textSize = 9f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(badgeCol)
                    setPadding((7 * dp).toInt(), (3 * dp).toInt(), (7 * dp).toInt(), (3 * dp).toInt())
                    background = ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, badgeCol, 0.14f), badgeCol)
                })
                c.addView(top)
                if (ip.asn > 0 || ip.org.isNotBlank()) c.addView(makeKvLine(ctx, "ASN / Org", "AS${ip.asn} · ${ip.org}", theme))
                val loc = listOf(ip.city, ip.country).filter { it.isNotBlank() }.joinToString(", ")
                if (loc.isNotBlank()) c.addView(makeKvLine(ctx, "Location", loc, theme))
                if (ip.ptrHost.isNotBlank()) c.addView(makeKvLine(ctx, "Reverse PTR", ip.ptrHost, theme))
                box.addView(c)
            }
        }
    }

    // ==========================================================================
    // SUB-TAB 4: TLS, SECURITY HEADERS, REDIRECT FLOW (#8) & HTML PHISHING SCAN
    // ==========================================================================
    private fun renderTlsWebTab(
        ctx: Context,
        box: LinearLayout,
        r: SiteForensicsReport,
        theme: AppThemeSpec,
        dp: Float,
        onRescanRequested: ((activeProbe: Boolean) -> Unit)?
    ) {
        if (!r.activeProbeUsed) {
            val stealthCard = makeCard(ctx, theme, dp)
            stealthCard.addView(makeCardTitle(ctx, "Stealth Mode Active (0 Packets Sent)", theme))
            stealthCard.addView(TextView(ctx).apply {
                text = "Active HTTP, TLS certificate, redirect unshortening, and JS-free HTML phishing checks were skipped so the target server is not alerted.\n\nTap below to run an Active Probe now."
                textSize = 12f
                setTextColor(theme.textSecondary)
                setPadding(0, (6 * dp).toInt(), 0, (10 * dp).toInt())
            })
            val btnProbe = TextView(ctx).apply {
                text = "RUN ACTIVE PROBE NOW"
                textSize = 11.5f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
                setTextColor(onAccent)
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 11f * dp
                    setColor(theme.accent)
                }
                setOnClickListener { onRescanRequested?.invoke(true) }
            }
            stealthCard.addView(btnProbe)
            box.addView(stealthCard)
            return
        }

        // Security Headers Grade + 2-Col Matrix (#7)
        box.addView(makeGradeAndCheckMatrixCard(ctx, "HTTP Security Headers", r.webGrade, r.webHeaderChecks, theme, dp))

        // Vertical Node Redirect Chain (#8)
        if (r.redirectChain.isNotEmpty()) {
            val rdCard = makeCard(ctx, theme, dp)
            rdCard.addView(makeCardTitle(ctx, "Redirect Node Flow (${r.redirectChain.size} hop)", theme))
            r.redirectChain.forEachIndexed { idx, node ->
                val isLast = (idx == r.redirectChain.lastIndex)
                val col = when {
                    node.isBlockedLocally -> theme.danger
                    !node.isHttps -> theme.warning
                    isLast -> theme.accent
                    else -> theme.info
                }
                val tag = "[${node.statusCode} ${if (node.isHttps) "HTTPS" else "HTTP"}]" + if (isLast) " TARGET" else ""
                rdCard.addView(makeFlowNodeRow(ctx, "${node.step}. ${node.host}", tag, col, !isLast, theme, dp))
            }
            box.addView(rdCard)
        }

        // TLS Certificate & SANs
        val tlsCard = makeCard(ctx, theme, dp)
        tlsCard.addView(makeCardTitle(ctx, "TLS Certificate & Footprint", theme))
        tlsCard.addView(makeKvLine(ctx, "Protocol / Cipher", "${r.tlsProtocol.ifBlank { "?" }} · ${r.tlsCipher.ifBlank { "-" }}", theme))
        tlsCard.addView(makeKvLine(ctx, "Subject / Issuer", "${r.tlsSubjectCn.ifBlank { "-" }} / ${r.tlsIssuer.ifBlank { "-" }}", theme))
        tlsCard.addView(makeKvLine(ctx, "Expiry", r.tlsExpiresDays?.let { "${it} days remaining" } ?: "Unknown", theme))
        tlsCard.addView(makeKvLine(ctx, "SAN Domains", "${r.tlsSanCount} total" + if (r.tlsSanSample.isNotEmpty()) " (${r.tlsSanSample.take(4).joinToString(", ")})" else "", theme))
        if (r.serverBanner.isNotBlank()) tlsCard.addView(makeKvLine(ctx, "Server Stack", r.serverBanner, theme))
        val metaFiles = listOfNotNull(
            r.hasRobotsTxt?.let { "robots.txt=${if (it) "YES" else "NO"}" },
            r.hasSecurityTxt?.let { "security.txt=${if (it) "YES" else "NO"}" }
        ).joinToString(" · ")
        if (metaFiles.isNotBlank()) tlsCard.addView(makeKvLine(ctx, "Metadata Files", metaFiles, theme))
        box.addView(tlsCard)

        // Passive HTML Phishing Scanner
        val htmlCard = makeCard(ctx, theme, dp)
        htmlCard.addView(makeCardTitle(ctx, "Passive HTML Phishing Scan (No JS)", theme))
        htmlCard.addView(makeKvLine(ctx, "Page <title>", r.htmlTitle.ifBlank { "(none)" }, theme))
        if (r.htmlTitleBrandMismatch.isNotBlank()) {
            htmlCard.addView(makeKvLine(ctx, "Brand Mismatch", "⚠ ${r.htmlTitleBrandMismatch}", theme))
        }
        htmlCard.addView(makeKvLine(ctx, "Password Form", if (r.htmlHasPasswordForm) "DETECTED" else "No", theme))
        htmlCard.addView(makeKvLine(ctx, "Card / Banking Form", if (r.htmlHasCardForm) "⚠ DETECTED" else "No", theme))
        htmlCard.addView(makeKvLine(ctx, "Exfiltration Hooks", r.htmlExfilTargets.ifEmpty { listOf("None detected") }.joinToString(", "), theme))
        box.addView(htmlCard)
    }

    // ==========================================================================
    // SHARED VISUAL BUILDING BLOCKS
    // ==========================================================================
    private fun makeGradeAndCheckMatrixCard(
        ctx: Context,
        title: String,
        grade: String,
        checks: List<SecurityCheckItem>,
        theme: AppThemeSpec,
        dp: Float
    ): LinearLayout {
        val card = makeCard(ctx, theme, dp)
        val hdr = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val gradeColor = when {
            grade.startsWith("A") -> theme.accent
            grade == "B" -> theme.info
            grade == "C" -> theme.warning
            else -> theme.danger
        }
        val tvGrade = TextView(ctx).apply {
            text = grade
            textSize = 18f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(gradeColor)
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else 11f * dp
                setColor(ColorUtils.blendARGB(theme.surface, gradeColor, 0.16f))
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), gradeColor)
            }
        }
        val tvTitle = TextView(ctx).apply {
            text = title
            textSize = 13.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
            setPadding((10 * dp).toInt(), 0, 0, 0)
        }
        hdr.addView(tvGrade, LinearLayout.LayoutParams((44 * dp).toInt(), (40 * dp).toInt()))
        hdr.addView(tvTitle, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        card.addView(hdr)

        // 2-Column Check Matrix (#7)
        for (i in checks.indices step 2) {
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = (6 * dp).toInt()
                }
            }
            for (c in 0..1) {
                val item = checks.getOrNull(i + c) ?: continue
                val col = when {
                    item.passed -> theme.accent
                    item.warnOnly -> theme.warning
                    else -> theme.danger
                }
                val icon = if (item.passed) "✓" else if (item.warnOnly) "!" else "✕"
                val pill = TextView(ctx).apply {
                    text = "$icon ${item.label}: ${item.statusText}"
                    textSize = 10f
                    typeface = Typeface.MONOSPACE
                    setTextColor(col)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding((8 * dp).toInt(), (6 * dp).toInt(), (8 * dp).toInt(), (6 * dp).toInt())
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.RECTANGLE
                        cornerRadius = if (theme.isEditorial) 3f * dp else 9f * dp
                        setColor(ColorUtils.blendARGB(theme.surface, col, if (theme.isLight) 0.06f else 0.13f))
                        setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(col, 130))
                    }
                }
                row.addView(pill, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (c == 0) marginEnd = (5 * dp).toInt()
                })
            }
            card.addView(row)
        }
        return card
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
            setPadding((4 * dp).toInt(), (4 * dp).toInt(), (10 * dp).toInt(), 0)
        }
        val dot = View(ctx).apply {
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color) }
        }
        spine.addView(dot, LinearLayout.LayoutParams((9 * dp).toInt(), (9 * dp).toInt()))
        if (drawConnectorBelow) {
            val line = View(ctx).apply { setBackgroundColor(ColorUtils.setAlphaComponent(theme.outline, 180)) }
            spine.addView(line, LinearLayout.LayoutParams((2 * dp).toInt(), (20 * dp).toInt()).apply { topMargin = (2 * dp).toInt() })
        }

        val info = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((9 * dp).toInt(), (7 * dp).toInt(), (9 * dp).toInt(), (7 * dp).toInt())
            background = if (theme.isEditorial) {
                ThemeStyler.editorialRowDividerDrawable(ctx, theme)
            } else {
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 9f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1 * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(color, 135))
                }
            }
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
        outer.addView(info, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { bottomMargin = (5 * dp).toInt() })
        return outer
    }

    private fun makeSubMeter(ctx: Context, label: String, pct: Int, theme: AppThemeSpec, dp: Float): LinearLayout {
        val col = colorForRisk(pct, theme)
        val box = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        box.addView(TextView(ctx).apply {
            text = "$label: $pct%"
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textSecondary)
        })
        val track = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            background = GradientDrawable().apply { shape = GradientDrawable.RECTANGLE; cornerRadius = 999f; setColor(theme.surfaceVariant) }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (6 * dp).toInt()).apply { topMargin = (3 * dp).toInt() }
        }
        val fillWeight = pct.coerceIn(4, 100).toFloat()
        val emptyWeight = (100f - fillWeight).coerceAtLeast(0f)
        track.addView(View(ctx).apply {
            background = GradientDrawable().apply { shape = GradientDrawable.RECTANGLE; cornerRadius = 999f; setColor(col) }
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, fillWeight))
        if (emptyWeight > 0f) {
            track.addView(View(ctx), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, emptyWeight))
        }
        box.addView(track)
        return box
    }

    private fun makeCard(ctx: Context, theme: AppThemeSpec, dp: Float): LinearLayout {
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val p = (12 * dp).toInt()
            setPadding(p, p, p, p)
            background = ThemeStyler.cardDrawable(ctx, theme)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (8 * dp).toInt()
            }
        }
    }

    private fun makeSectionLabel(ctx: Context, text: String, theme: AppThemeSpec, dp: Float): TextView {
        return TextView(ctx).apply {
            this.text = text
            textSize = 10f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(theme.textTertiary)
            setPadding((2 * dp).toInt(), (4 * dp).toInt(), 0, (5 * dp).toInt())
        }
    }

    private fun makeCardTitle(ctx: Context, text: String, theme: AppThemeSpec): TextView {
        return TextView(ctx).apply {
            this.text = text
            textSize = 13.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
        }
    }

    private fun makeKvLine(ctx: Context, key: String, value: String, theme: AppThemeSpec): LinearLayout {
        val dp = ctx.resources.displayMetrics.density
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, (4 * dp).toInt(), 0, (2 * dp).toInt())
            addView(TextView(ctx).apply {
                text = key
                textSize = 11f
                setTextColor(theme.textTertiary)
                layoutParams = LinearLayout.LayoutParams((108 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
            })
            addView(TextView(ctx).apply {
                text = value
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(theme.textPrimary)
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
