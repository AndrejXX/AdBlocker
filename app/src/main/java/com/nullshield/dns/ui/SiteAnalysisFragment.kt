package com.nullshield.dns.ui

import android.os.Bundle
import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.ColorUtils
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.RecentUrlEntry
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import kotlinx.coroutines.launch
import java.util.Locale

class SiteAnalysisFragment : Fragment() {

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var recentUrls: List<RecentUrlEntry> = emptyList()
    private var searchQuery: String = ""
    private var onlyRiskyOrNew: Boolean = false

    private lateinit var etSearch: EditText
    private lateinit var btnFilter: TextView
    private lateinit var btnRefresh: TextView
    private lateinit var tvCount: TextView
    private lateinit var containerUrls: LinearLayout

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        if (app.configStore.current.appLanguage == "hr") {
            // keep layout structure clean
        }
        currentTheme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)

        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val padH = (16 * dp).toInt()
            setPadding(padH, (14 * dp).toInt(), padH, (96 * dp).toInt())
            setBackgroundColor(currentTheme.bg)
        }

        // Header
        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        val titleTv = TextView(ctx).apply {
            text = "Site Analysis"
            textSize = 20f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(currentTheme.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnFilter = TextView(ctx).apply {
            text = "ALL"
            textSize = 10f
            typeface = android.graphics.Typeface.MONOSPACE
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(currentTheme.info)
            val pH = (10 * dp).toInt()
            val pV = (6 * dp).toInt()
            setPadding(pH, pV, pH, pV)
            background = ThemeStyler.pillDrawable(ctx, currentTheme)
            setOnClickListener {
                onlyRiskyOrNew = !onlyRiskyOrNew
                btnFilter.text = if (onlyRiskyOrNew) "NEW/BLK" else "ALL"
                btnFilter.setTextColor(if (onlyRiskyOrNew) currentTheme.warning else currentTheme.info)
                renderList()
            }
        }
        btnRefresh = TextView(ctx).apply {
            text = "REFRESH"
            textSize = 10f
            typeface = android.graphics.Typeface.MONOSPACE
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(currentTheme.accent)
            val pH = (10 * dp).toInt()
            val pV = (6 * dp).toInt()
            setPadding(pH, pV, pH, pV)
            background = ThemeStyler.pillDrawable(ctx, currentTheme)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginStart = (6 * dp).toInt()
            }
            setOnClickListener {
                app.activityLog.forceRefreshFlows()
                renderList()
                Toast.makeText(ctx, "Recent URLs refreshed", Toast.LENGTH_SHORT).show()
            }
        }
        header.addView(titleTv)
        header.addView(btnFilter)
        header.addView(btnRefresh)
        root.addView(header)

        // Search + custom URL scan row
        val searchRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (10 * dp).toInt()
            }
        }
        etSearch = EditText(ctx).apply {
            hint = "Search recent URL or type any domain to scan…"
            setSingleLine(true)
            textSize = 13f
            setTextColor(currentTheme.textPrimary)
            setHintTextColor(currentTheme.textTertiary)
            setPadding((12 * dp).toInt(), (9 * dp).toInt(), (12 * dp).toInt(), (9 * dp).toInt())
            background = ThemeStyler.cardDrawable(ctx, currentTheme)
            doAfterTextChanged {
                searchQuery = it?.toString()?.trim()?.lowercase(Locale.ROOT).orEmpty()
                renderList()
            }
        }
        val btnScanCustom = TextView(ctx).apply {
            text = "SCAN"
            textSize = 10f
            typeface = android.graphics.Typeface.MONOSPACE
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            val onAccent = if (ColorUtils.calculateLuminance(currentTheme.accent) > 0.45) 0xFF041510.toInt() else 0xFFFFFFFF.toInt()
            setTextColor(onAccent)
            val pH = (12 * dp).toInt()
            val pV = (10 * dp).toInt()
            setPadding(pH, pV, pH, pV)
            background = ThemeStyler.pillDrawable(ctx, currentTheme, currentTheme.accent, currentTheme.accent)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginStart = (8 * dp).toInt()
            }
            setOnClickListener {
                SiteAnalyzerDialog.show(ctx, app, etSearch.text?.toString()?.trim().orEmpty())
            }
        }
        searchRow.addView(etSearch, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        searchRow.addView(btnScanCustom)
        root.addView(searchRow)

        tvCount = TextView(ctx).apply {
            text = "Tap any URL for WHOIS, GeoIP, Safety, DNS & TLS forensics"
            textSize = 11f
            setTextColor(currentTheme.textSecondary)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
                bottomMargin = (6 * dp).toInt()
            }
        }
        root.addView(tvCount)

        containerUrls = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
        }
        val scroll = ScrollView(ctx).apply {
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(containerUrls)
        }
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        return root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val next = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (next.id != currentTheme.id) {
                            currentTheme = next
                            view.setBackgroundColor(next.bg)
                            renderList()
                        }
                    }
                }
                launch {
                    app.activityLog.stats.collect { st ->
                        recentUrls = st.recentUrls
                        renderList()
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        runCatching { app.activityLog.forceRefreshFlows() }
    }

    private fun renderList() {
        if (!isAdded) return
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        if (app.configStore.current.appLanguage == "hr") {
            // keep layout structure clean
        }
        containerUrls.removeAllViews()

        val filtered = recentUrls.filter { item ->
            val matchesFilter = !onlyRiskyOrNew || item.lastAction == DnsAction.BLOCKED || item.isFirstSeen || item.isFirstIn30d
            val matchesQuery = searchQuery.isEmpty() ||
                item.domain.contains(searchQuery, true) ||
                item.appLabel.contains(searchQuery, true)
            matchesFilter && matchesQuery
        }

        tvCount.text = "${filtered.size} recent URLs · Tap any link for full WHOIS, GeoIP & Safety report"

        if (filtered.isEmpty()) {
            val empty = TextView(ctx).apply {
                text = "No recent URLs match this filter yet. Browse a site or tap SCAN above."
                textSize = 13f
                setTextColor(currentTheme.textSecondary)
                setPadding(0, (24 * dp).toInt(), 0, (24 * dp).toInt())
            }
            containerUrls.addView(empty)
            return
        }

        val now = System.currentTimeMillis()
        for (item in filtered) {
            val card = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                isClickable = true
                isFocusable = true
                val pH = (13 * dp).toInt()
                val pV = (11 * dp).toInt()
                setPadding(pH, pV, pH, pV)
                background = ThemeStyler.cardDrawable(ctx, currentTheme)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = (8 * dp).toInt()
                }
                setOnClickListener {
                    SiteAnalyzerDialog.show(ctx, app, item.domain)
                }
            }

            val topRow = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
            }
            val tvDom = TextView(ctx).apply {
                text = item.domain
                textSize = 13.5f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(currentTheme.textPrimary)
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            val badgeText = when {
                item.isFirstSeen -> "NEW"
                item.isFirstIn30d -> "30D"
                item.lastAction == DnsAction.BLOCKED -> "BLK"
                else -> "×${item.hitCount}"
            }
            val badgeColor = when {
                item.lastAction == DnsAction.BLOCKED -> currentTheme.danger
                item.isFirstSeen -> currentTheme.info
                item.isFirstIn30d -> currentTheme.warning
                else -> currentTheme.accent
            }
            val tvBadge = TextView(ctx).apply {
                text = badgeText
                textSize = 9.5f
                typeface = android.graphics.Typeface.MONOSPACE
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(badgeColor)
                setPadding((8 * dp).toInt(), (3 * dp).toInt(), (8 * dp).toInt(), (3 * dp).toInt())
                background = ThemeStyler.pillDrawable(ctx, currentTheme, ColorUtils.blendARGB(currentTheme.surface, badgeColor, 0.16f), badgeColor)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginStart = (8 * dp).toInt()
                }
            }
            topRow.addView(tvDom)
            topRow.addView(tvBadge)
            card.addView(topRow)

            val relTime = DateUtils.getRelativeTimeSpanString(item.lastSeenMs, now, DateUtils.MINUTE_IN_MILLIS)
            val appPart = if (item.appLabel.isNotBlank()) " · ${item.appLabel}" else ""
            val pinPart = if (item.isWatchlisted) " · ★PIN" else ""
            val tvMeta = TextView(ctx).apply {
                text = "$relTime$appPart$pinPart · ${item.lastQueryType} · ${item.lastLatencyMs}ms · ${item.lastReason.name}"
                textSize = 10.5f
                typeface = android.graphics.Typeface.MONOSPACE
                setTextColor(currentTheme.textSecondary)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = (3 * dp).toInt()
                }
            }
            card.addView(tvMeta)
            containerUrls.addView(card)
        }
    }
}
