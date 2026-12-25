package com.nullshield.dns.ui

import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.TextUtils
import android.text.format.DateUtils
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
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
import com.nullshield.dns.R
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.RecentUrlEntry
import com.nullshield.dns.engine.SiteForensicsEngine
import com.nullshield.dns.engine.SiteForensicsReport
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.TimelineSpineView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class SiteAnalysisFragment : Fragment() {

    private enum class FeedMode(val label: String) {
        RECENT("RECENT"),
        RISKY("HIGH RISK"),
        NEW_30D("NEW / 30 d"),
        BLOCKED("BLOCKED"),
        HISTORY("HISTORY")
    }

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var recentUrls: List<RecentUrlEntry> = emptyList()
    private var savedHistory: List<SiteForensicsReport> = emptyList()
    private var searchQuery: String = ""
    private var feedMode: FeedMode = FeedMode.RECENT
    private var activeProbeMode: Boolean = false // Default STEALTH (0 packets to target)
    private var activeReport: SiteForensicsReport? = null
    private var scanJob: Job? = null
    private var pendingExternalUrl: String? = null

    private lateinit var rootLayout: LinearLayout
    private lateinit var tvTitle: TextView
    private lateinit var btnStealthMode: TextView
    private lateinit var btnActiveMode: TextView
    private lateinit var etSearch: EditText
    private lateinit var btnScanCustom: TextView
    private lateinit var feedFiltersScroll: HorizontalScrollView
    private val feedChipViews = ArrayList<TextView>(5)
    private lateinit var feedSubRow: LinearLayout
    private lateinit var tvSubtitle: TextView
    private lateinit var btnLegendSite: TextView
    private lateinit var btnRefreshSite: ImageButton
    private lateinit var btnClearSite: ImageButton
    private lateinit var feedScroll: ScrollView
    private lateinit var containerFeed: LinearLayout

    private lateinit var reportHeaderRow: LinearLayout
    private lateinit var btnBackToFeed: TextView
    private lateinit var tvReportModeHint: TextView
    private lateinit var scanProgress: ProgressBar
    private lateinit var reportScroll: ScrollView
    private lateinit var containerReport: LinearLayout

    fun analyzeExternalUrl(rawSharedText: String) {
        val url = SiteForensicsEngine.extractFirstUrlFromSharedText(rawSharedText)
        if (!isAdded || !::etSearch.isInitialized) {
            pendingExternalUrl = url
            return
        }
        // Always default to STEALTH when analyzing shared SMS/WhatsApp links!
        activeProbeMode = false
        updateModeToggleUi()
        etSearch.setText(url)
        startForensicsScan(url, useActiveProbe = false)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        currentTheme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)

        rootLayout = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val padH = (15 * dp).toInt()
            val embedded = arguments?.getBoolean(ARG_EMBEDDED, false) == true
            setPadding(padH, ((if (embedded) 4 else 12) * dp).toInt(), padH, (92 * dp).toInt())
            setBackgroundColor(currentTheme.bg)
        }

        // ======================================================================
        // HEADER: Title + ? Help + Segmented STEALTH / ACTIVE Toggle (#3)
        // ======================================================================
        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val isEmbedded = arguments?.getBoolean(ARG_EMBEDDED, false) == true
        tvTitle = TextView(ctx).apply {
            text = if (isEmbedded) "URL & Risk Forensics" else getString(R.string.site_analysis_title)
            textSize = if (isEmbedded) 13f else 19f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(if (isEmbedded) currentTheme.textSecondary else currentTheme.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnHelp = ImageView(ctx).apply {
            setImageResource(R.drawable.ic_help_circle)
            setPadding((5 * dp).toInt(), (5 * dp).toInt(), (5 * dp).toInt(), (5 * dp).toInt())
            isClickable = true
            isFocusable = true
            contentDescription = "Site Analysis Help"
            setOnClickListener {
                HelpDialog.show(ctx, HelpDialog.SITE_ANALYSIS_TITLE, HelpDialog.SITE_ANALYSIS_MSG)
            }
        }

        // Segmented Stealth / Active Pill (#3)
        val modePillBox = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding((2 * dp).toInt(), (2 * dp).toInt(), (2 * dp).toInt(), (2 * dp).toInt())
            background = ThemeStyler.pillDrawable(ctx, currentTheme, currentTheme.surface, currentTheme.outline)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginStart = (6 * dp).toInt()
            }
        }
        btnStealthMode = TextView(ctx).apply {
            text = getString(R.string.site_mode_stealth)
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            setPadding((9 * dp).toInt(), (5 * dp).toInt(), (9 * dp).toInt(), (5 * dp).toInt())
            setOnClickListener {
                if (activeProbeMode) {
                    activeProbeMode = false
                    updateModeToggleUi()
                    Toast.makeText(ctx, "Stealth Mode: 0 packets sent to target", Toast.LENGTH_SHORT).show()
                }
            }
        }
        btnActiveMode = TextView(ctx).apply {
            text = getString(R.string.site_mode_active)
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            setPadding((9 * dp).toInt(), (5 * dp).toInt(), (9 * dp).toInt(), (5 * dp).toInt())
            setOnClickListener {
                if (!activeProbeMode) {
                    activeProbeMode = true
                    updateModeToggleUi()
                    Toast.makeText(ctx, "Active Mode: HTTP/TLS, Redirects & HTML scan enabled", Toast.LENGTH_SHORT).show()
                }
            }
        }
        modePillBox.addView(btnStealthMode)
        modePillBox.addView(btnActiveMode)

        header.addView(tvTitle)
        header.addView(btnHelp, LinearLayout.LayoutParams((28 * dp).toInt(), (28 * dp).toInt()))
        header.addView(modePillBox)
        rootLayout.addView(header)

        // ======================================================================
        // SEARCH / URL INPUT + SCAN BUTTON
        // ======================================================================
        val searchRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (9 * dp).toInt()
            }
        }
        etSearch = EditText(ctx).apply {
            hint = "Paste URL or search recent domains…"
            setSingleLine(true)
            textSize = 13f
            setTextColor(currentTheme.textPrimary)
            setHintTextColor(currentTheme.textTertiary)
            setPadding((12 * dp).toInt(), (9 * dp).toInt(), (12 * dp).toInt(), (9 * dp).toInt())
            background = ThemeStyler.inputDrawable(ctx, currentTheme)
            doAfterTextChanged {
                searchQuery = it?.toString()?.trim()?.lowercase(Locale.ROOT).orEmpty()
                if (activeReport == null) renderFeed()
            }
        }
        ThemeStyler.attachSearchClearButton(etSearch, currentTheme)
        btnScanCustom = TextView(ctx).apply {
            text = "SCAN"
            textSize = 11f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(currentTheme.textPrimary)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (currentTheme.isEditorial) 3f * dp else 11f * dp
                setColor(currentTheme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), currentTheme.outline)
            }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginStart = (8 * dp).toInt()
            }
            setOnClickListener {
                val target = etSearch.text?.toString()?.trim().orEmpty()
                if (target.isEmpty()) {
                    Toast.makeText(ctx, "Type or paste a URL / domain to scan", Toast.LENGTH_SHORT).show()
                } else {
                    startForensicsScan(target, activeProbeMode)
                }
            }
        }
        searchRow.addView(etSearch, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        searchRow.addView(btnScanCustom)
        rootLayout.addView(searchRow)

        // ======================================================================
        // FEED FILTER BAR (RECENT / HIGH RISK / NEW / BLOCKED / HISTORY)
        // ======================================================================
        val chipsRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        feedChipViews.clear()
        FeedMode.entries.forEach { mode ->
            val chip = TextView(ctx).apply {
                text = mode.label
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                isClickable = true
                isFocusable = true
                setPadding((10 * dp).toInt(), (6 * dp).toInt(), (10 * dp).toInt(), (6 * dp).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = (6 * dp).toInt()
                }
                setOnClickListener {
                    feedMode = mode
                    if (mode == FeedMode.HISTORY) savedHistory = app.siteHistoryStore.loadAll()
                    updateFeedChipsUi()
                    renderFeed()
                }
            }
            feedChipViews.add(chip)
            chipsRow.addView(chip)
        }
        feedFiltersScroll = HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (9 * dp).toInt()
            }
            addView(chipsRow)
        }
        rootLayout.addView(feedFiltersScroll)

        feedSubRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (7 * dp).toInt()
                bottomMargin = (6 * dp).toInt()
            }
        }
        tvSubtitle = TextView(ctx).apply {
            text = "Tap any URL for full Risk, Phishing, WHOIS & DNS Forensics"
            textSize = 11f
            setTextColor(currentTheme.textSecondary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = (6 * dp).toInt()
            }
        }
        btnRefreshSite = ImageButton(ctx).apply {
            setImageResource(R.drawable.ic_refresh)
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "Refresh site feed"
            val p = (6 * dp).toInt()
            setPadding(p, p, p, p)
            background = ThemeStyler.pillDrawable(ctx, currentTheme)
            setColorFilter(currentTheme.textSecondary)
            layoutParams = LinearLayout.LayoutParams((30 * dp).toInt(), (30 * dp).toInt()).apply {
                marginEnd = (5 * dp).toInt()
            }
            setOnClickListener {
                app.activityLog.forceRefreshFlows()
                recentUrls = app.activityLog.stats.value.recentUrls
                savedHistory = app.siteHistoryStore.loadAll()
                renderFeed()
                Toast.makeText(ctx, "Site feed refreshed", Toast.LENGTH_SHORT).show()
            }
        }
        btnClearSite = ImageButton(ctx).apply {
            setImageResource(R.drawable.ic_delete)
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "Clear site list"
            val p = (6 * dp).toInt()
            setPadding(p, p, p, p)
            background = ThemeStyler.pillDrawable(ctx, currentTheme)
            setColorFilter(currentTheme.textSecondary)
            layoutParams = LinearLayout.LayoutParams((30 * dp).toInt(), (30 * dp).toInt())
            setOnClickListener {
                if (feedMode == FeedMode.HISTORY) {
                    if (savedHistory.isEmpty()) {
                        Toast.makeText(ctx, "History is already empty", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(ctx)
                        .setTitle("Clear Saved Reports?")
                        .setMessage("Delete all ${savedHistory.size} saved offline Site Analysis reports?")
                        .setPositiveButton("Clear") { _, _ ->
                            app.siteHistoryStore.clear()
                            savedHistory = emptyList()
                            renderFeed()
                            Toast.makeText(ctx, "Saved history cleared", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                } else {
                    if (recentUrls.isEmpty()) {
                        Toast.makeText(ctx, "Feed is already empty", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(ctx)
                        .setTitle("Clear Recent Site Feed?")
                        .setMessage("Clear recent domains from the active DNS log buffer?")
                        .setPositiveButton("Clear") { _, _ ->
                            app.activityLog.clearLog()
                            recentUrls = emptyList()
                            renderFeed()
                            Toast.makeText(ctx, "Site feed cleared", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
            }
        }
        btnLegendSite = TextView(ctx).apply {
            text = getString(R.string.btn_legend)
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            gravity = Gravity.CENTER
            setPadding((9 * dp).toInt(), (6 * dp).toInt(), (9 * dp).toInt(), (6 * dp).toInt())
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, (30 * dp).toInt()).apply {
                marginEnd = (5 * dp).toInt()
            }
            setOnClickListener { BadgeLegendDialog.show(ctx, currentTheme) }
        }
        styleLegendButton(ctx, currentTheme)
        feedSubRow.addView(tvSubtitle)
        feedSubRow.addView(btnLegendSite)
        feedSubRow.addView(btnRefreshSite)
        feedSubRow.addView(btnClearSite)
        rootLayout.addView(feedSubRow)

        // ======================================================================
        // FEED CONTAINER
        // ======================================================================
        containerFeed = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        feedScroll = ScrollView(ctx).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(containerFeed)
        }
        rootLayout.addView(feedScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        // ======================================================================
        // INLINE FORENSICS REPORT VIEW (hidden until a URL is tapped/scanned)
        // ======================================================================
        reportHeaderRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * dp).toInt()
                bottomMargin = (6 * dp).toInt()
            }
        }
        btnBackToFeed = TextView(ctx).apply {
            text = "←  BACK"
            textSize = 11.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            gravity = Gravity.CENTER
            setPadding((14 * dp).toInt(), (8 * dp).toInt(), (14 * dp).toInt(), (8 * dp).toInt())
            setOnClickListener { showFeedView() }
        }
        styleBackButton(ctx, currentTheme)
        tvReportModeHint = TextView(ctx).apply {
            text = ""
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setTextColor(currentTheme.textSecondary)
            gravity = Gravity.END
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        reportHeaderRow.addView(btnBackToFeed)
        reportHeaderRow.addView(tvReportModeHint)
        rootLayout.addView(reportHeaderRow)

        scanProgress = ProgressBar(ctx).apply {
            visibility = View.GONE
            setPadding(0, (24 * dp).toInt(), 0, (12 * dp).toInt())
        }
        rootLayout.addView(scanProgress, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        containerReport = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        reportScroll = ScrollView(ctx).apply {
            isVerticalScrollBarEnabled = false
            visibility = View.GONE
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(containerReport)
        }
        rootLayout.addView(reportScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        updateModeToggleUi()
        updateFeedChipsUi()
        return rootLayout
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        savedHistory = app.siteHistoryStore.loadAll()

        pendingExternalUrl?.let { pending ->
            pendingExternalUrl = null
            analyzeExternalUrl(pending)
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val next = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (next.id != currentTheme.id) {
                            currentTheme = next
                            val dp = resources.displayMetrics.density
                            rootLayout.setBackgroundColor(next.bg)
                            tvTitle.setTextColor(next.textPrimary)
                            ThemeStyler.styleEditText(etSearch, next)
                            ThemeStyler.attachSearchClearButton(etSearch, next)
                            tvSubtitle.setTextColor(next.textSecondary)
                            btnRefreshSite.background = ThemeStyler.pillDrawable(requireContext(), next)
                            btnRefreshSite.setColorFilter(next.textSecondary)
                            btnClearSite.background = ThemeStyler.pillDrawable(requireContext(), next)
                            btnClearSite.setColorFilter(next.textSecondary)
                            btnScanCustom.setTextColor(next.textPrimary)
                            btnScanCustom.background = GradientDrawable().apply {
                                shape = GradientDrawable.RECTANGLE
                                cornerRadius = if (next.isEditorial) 3f * dp else 11f * dp
                                setColor(next.surfaceVariant)
                                setStroke((1f * dp).toInt().coerceAtLeast(1), next.outline)
                            }
                            styleBackButton(requireContext(), next)
                            styleLegendButton(requireContext(), next)
                            updateModeToggleUi()
                            updateFeedChipsUi()
                            activeReport?.let { rep -> renderInlineReport(rep) } ?: renderFeed()
                        }
                    }
                }
                launch {
                    app.activityLog.stats.collect { st ->
                        recentUrls = st.recentUrls
                        if (activeReport == null && feedMode != FeedMode.HISTORY) renderFeed()
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        runCatching {
            app.activityLog.forceRefreshFlows()
            savedHistory = app.siteHistoryStore.loadAll()
        }
    }

    private fun styleBackButton(ctx: android.content.Context, theme: AppThemeSpec) {
        val dp = ctx.resources.displayMetrics.density
        val accentBlue = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()
        btnBackToFeed.setTextColor(accentBlue)
        btnBackToFeed.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 5f * dp else 12f * dp
            setColor(ColorUtils.blendARGB(theme.surface, accentBlue, if (theme.isLight) 0.12f else 0.20f))
            setStroke((1.5f * dp).toInt().coerceAtLeast(1), accentBlue)
        }
    }

    private fun styleLegendButton(ctx: android.content.Context, theme: AppThemeSpec) {
        val accentBlue = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()
        btnLegendSite.setTextColor(accentBlue)
        btnLegendSite.background = ThemeStyler.pillDrawable(ctx, theme)
    }

    private fun updateModeToggleUi() {
        if (!isAdded) return
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        val stealthActive = !activeProbeMode
        val stealthColor = currentTheme.info
        val activeColor = currentTheme.warning

        btnStealthMode.background = if (stealthActive) {
            GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(ColorUtils.blendARGB(currentTheme.surface, stealthColor, 0.25f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), stealthColor)
            }
        } else null
        btnStealthMode.setTextColor(if (stealthActive) stealthColor else currentTheme.textTertiary)

        btnActiveMode.background = if (!stealthActive) {
            GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(ColorUtils.blendARGB(currentTheme.surface, activeColor, 0.25f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), activeColor)
            }
        } else null
        btnActiveMode.setTextColor(if (!stealthActive) activeColor else currentTheme.textTertiary)
    }

    private fun updateFeedChipsUi() {
        if (!isAdded) return
        val ctx = requireContext()
        FeedMode.entries.forEachIndexed { idx, mode ->
            val tv = feedChipViews.getOrNull(idx) ?: return@forEachIndexed
            val selected = (mode == feedMode)
            if (currentTheme.isEditorial) {
                tv.background = ThemeStyler.editorialTabDrawable(ctx, currentTheme, selected)
                tv.setTextColor(when {
                    selected -> currentTheme.textPrimary
                    mode == FeedMode.RISKY -> currentTheme.textSecondary
                    else -> currentTheme.textSecondary
                })
            } else {
                val color = when {
                    selected -> currentTheme.accent
                    mode == FeedMode.RISKY -> currentTheme.danger
                    else -> currentTheme.textSecondary
                }
                val fill = if (selected) ColorUtils.blendARGB(currentTheme.surface, currentTheme.accent, 0.20f) else currentTheme.surface
                val stroke = if (selected) currentTheme.accent else currentTheme.outline
                tv.background = ThemeStyler.pillDrawable(ctx, currentTheme, fill, stroke)
                tv.setTextColor(color)
            }
        }
    }

    fun handleBackPress(): Boolean {
        if (!isAdded || !::reportScroll.isInitialized) return false
        if (activeReport != null || reportScroll.visibility == View.VISIBLE || scanProgress.visibility == View.VISIBLE) {
            showFeedView()
            return true
        }
        return false
    }

    private fun showFeedView() {
        scanJob?.cancel()
        activeReport = null
        reportHeaderRow.visibility = View.GONE
        scanProgress.visibility = View.GONE
        reportScroll.visibility = View.GONE
        feedFiltersScroll.visibility = View.VISIBLE
        feedSubRow.visibility = View.VISIBLE
        feedScroll.visibility = View.VISIBLE
        savedHistory = app.siteHistoryStore.loadAll()
        renderFeed()
    }

    private fun startForensicsScan(rawInput: String, useActiveProbe: Boolean) {
        val ctx = requireContext()
        scanJob?.cancel()
        feedFiltersScroll.visibility = View.GONE
        feedSubRow.visibility = View.GONE
        feedScroll.visibility = View.GONE
        reportHeaderRow.visibility = View.VISIBLE
        tvReportModeHint.text = if (useActiveProbe) "Active Probe running…" else "Stealth OSINT scan…"
        scanProgress.visibility = View.VISIBLE
        reportScroll.visibility = View.GONE

        scanJob = viewLifecycleOwner.lifecycleScope.launch {
            val prev = withContext(Dispatchers.IO) {
                val cleaned = rawInput.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore("?")
                app.siteHistoryStore.findLatestForDomain(cleaned)
            }
            val report = withContext(Dispatchers.IO) {
                SiteForensicsEngine.analyze(app, rawInput, activeProbe = useActiveProbe, previousReport = prev)
            }
            if (!isAdded) return@launch
            scanProgress.visibility = View.GONE
            if (report == null) {
                Toast.makeText(ctx, "Invalid URL or domain", Toast.LENGTH_SHORT).show()
                showFeedView()
                return@launch
            }
            withContext(Dispatchers.IO) { app.siteHistoryStore.save(report) }
            savedHistory = app.siteHistoryStore.loadAll()
            activeReport = report
            renderInlineReport(report)
        }
    }

    private fun renderInlineReport(report: SiteForensicsReport) {
        if (!isAdded) return
        val ctx = requireContext()
        feedFiltersScroll.visibility = View.GONE
        feedSubRow.visibility = View.GONE
        feedScroll.visibility = View.GONE
        reportHeaderRow.visibility = View.VISIBLE
        val modeTag = if (report.activeProbeUsed) "ACTIVE PROBE" else "STEALTH"
        val durTag = if (report.scanDurationMs > 0L) " · ${report.scanDurationMs}ms" else ""
        tvReportModeHint.text = "$modeTag$durTag · ${DateUtils.getRelativeTimeSpanString(report.scannedAtMs, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS)}"
        scanProgress.visibility = View.GONE
        reportScroll.visibility = View.VISIBLE
        reportScroll.scrollTo(0, 0)

        SiteReportViewRenderer.renderInto(
            context = ctx,
            container = containerReport,
            app = app,
            report = report,
            theme = currentTheme,
            onRescanRequested = { useActive ->
                activeProbeMode = useActive
                updateModeToggleUi()
                startForensicsScan(report.anatomy.rawInput.ifBlank { report.domain }, useActiveProbe = useActive)
            }
        )
    }

    private fun renderFeed() {
        if (!isAdded) return
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        containerFeed.removeAllViews()

        if (feedMode == FeedMode.HISTORY) {
            val list = savedHistory.filter { searchQuery.isEmpty() || it.domain.contains(searchQuery, true) }
            tvSubtitle.text = "${list.size} saved offline reports · Tap to view or Re-scan & Diff"
            if (list.isEmpty()) {
                containerFeed.addView(TextView(ctx).apply {
                    text = "No saved scans yet. Tap any URL or paste a link above to build offline forensics history."
                    textSize = 12.5f; setTextColor(currentTheme.textSecondary); setPadding(0, (24 * dp).toInt(), 0, 0)
                })
                return
            }
            val now = System.currentTimeMillis()
            list.forEachIndexed { idx, rep ->
                val barCol = when {
                    rep.safetyScore < 40 -> currentTheme.danger
                    rep.safetyScore < 75 -> currentTheme.warning
                    else -> currentTheme.accent
                }
                val rel = DateUtils.getRelativeTimeSpanString(rep.scannedAtMs, now, DateUtils.MINUTE_IN_MILLIS)
                val meta = "$rel · ${if (rep.activeProbeUsed) "ACTIVE" else "STEALTH"} · Phish ${rep.phishingScore}% · Mal ${rep.malwareScore}%"
                containerFeed.addView(makeFeedCard(
                    ctx, dp, rep.domain, meta,
                    badge = if (currentTheme.isEditorial) rep.safetyScore.toString() else "SAFE ${rep.safetyScore}/100",
                    statusColor = barCol,
                    timestampMs = rep.scannedAtMs,
                    isFirst = (idx == 0),
                    isLast = (idx == list.lastIndex),
                    isBlocked = (rep.localAction == "BLOCKED"),
                    onClick = { activeReport = rep; renderInlineReport(rep) }
                ))
            }
            return
        }

        val filtered = recentUrls.filter { item ->
            val hint = SiteForensicsEngine.quickRiskHint(item.domain)
            val matchesMode = when (feedMode) {
                FeedMode.RECENT -> true
                FeedMode.RISKY -> hint != null || item.lastAction == DnsAction.BLOCKED
                FeedMode.NEW_30D -> item.isFirstSeen || item.isFirstIn30d
                FeedMode.BLOCKED -> item.lastAction == DnsAction.BLOCKED
                FeedMode.HISTORY -> true
            }
            val matchesQuery = searchQuery.isEmpty() ||
                item.domain.contains(searchQuery, true) ||
                item.appLabel.contains(searchQuery, true)
            matchesMode && matchesQuery
        }

        tvSubtitle.text = "${filtered.size} recent URLs · Mode: ${if (activeProbeMode) "ACTIVE" else "STEALTH (safe)"}"
        if (filtered.isEmpty()) {
            containerFeed.addView(TextView(ctx).apply {
                text = "No matching URLs yet. Browse any site or paste a link above and tap SCAN."
                textSize = 12.5f; setTextColor(currentTheme.textSecondary); setPadding(0, (24 * dp).toInt(), 0, 0)
            })
            return
        }

        val now = System.currentTimeMillis()
        val historyByDomain = savedHistory.associateBy { it.domain.lowercase(Locale.ROOT) }
        filtered.forEachIndexed { idx, item ->
            val savedRep = historyByDomain[item.domain.lowercase(Locale.ROOT)]
            val riskHint = SiteForensicsEngine.quickRiskHint(item.domain)
            val badgeText = when {
                currentTheme.isEditorial && savedRep != null -> savedRep.safetyScore.toString()
                riskHint != null -> if (currentTheme.isEditorial) "!" else riskHint
                item.lastAction == DnsAction.BLOCKED -> "BLK"
                item.isFirstSeen -> "NEW"
                item.isFirstIn30d -> "30 d"
                else -> "×${item.hitCount}"
            }
            val isBlocked = (item.lastAction == DnsAction.BLOCKED)
            val statusCol = when {
                isBlocked || riskHint != null -> currentTheme.danger
                savedRep != null && savedRep.safetyScore < 40 -> currentTheme.danger
                savedRep != null && savedRep.safetyScore < 75 -> currentTheme.warning
                savedRep != null -> currentTheme.accent
                item.isFirstSeen || item.isFirstIn30d -> currentTheme.info
                else -> currentTheme.accent
            }
            val relTime = DateUtils.getRelativeTimeSpanString(item.lastSeenMs, now, DateUtils.MINUTE_IN_MILLIS)
            val appPart = if (item.appLabel.isNotBlank()) " · ${item.appLabel}" else ""
            val pinPart = if (item.isWatchlisted) " · ★PIN" else ""
            val hintPart = if (riskHint != null) "$riskHint · " else ""
            val meta = "$hintPart$relTime$appPart$pinPart · ${item.lastQueryType} · ${item.lastLatencyMs}ms"
            containerFeed.addView(makeFeedCard(
                ctx, dp, item.domain, meta, badgeText, statusCol,
                timestampMs = item.lastSeenMs,
                isFirst = (idx == 0),
                isLast = (idx == filtered.lastIndex),
                isBlocked = isBlocked,
                onClick = { startForensicsScan(item.domain, activeProbeMode) }
            ))
        }
    }

    private fun formatStackedTime(tsMs: Long): String {
        val sec = ((System.currentTimeMillis() - tsMs) / 1000L).coerceAtLeast(0L)
        return when {
            sec < 60L -> "${sec}s\nnow"
            sec < 3600L -> "${sec / 60L}m"
            sec < 86400L -> "${sec / 3600L}h"
            else -> "${sec / 86400L}d"
        }
    }

    private fun makeFeedCard(
        ctx: android.content.Context,
        dp: Float,
        domain: String,
        meta: String,
        badge: String,
        statusColor: Int,
        timestampMs: Long = System.currentTimeMillis(),
        isFirst: Boolean = false,
        isLast: Boolean = false,
        isBlocked: Boolean = false,
        onClick: () -> Unit
    ): LinearLayout {
        val domainTextColor = if (isBlocked) currentTheme.danger else currentTheme.textPrimary
        if (currentTheme.isEditorial) {
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                setPadding((2 * dp).toInt(), (10 * dp).toInt(), (4 * dp).toInt(), (10 * dp).toInt())
                background = if (!isLast) ThemeStyler.editorialRowDividerDrawable(ctx, currentTheme) else null
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                setOnClickListener { onClick() }
            }
            val tvTime = TextView(ctx).apply {
                text = formatStackedTime(timestampMs)
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(statusColor)
                gravity = Gravity.CENTER
                maxLines = 2
            }
            val spine = TimelineSpineView(ctx).apply {
                configure(
                    spineColor = currentTheme.outline,
                    dotColor = statusColor,
                    hideTop = isFirst,
                    hideBottom = isLast,
                    highlightRing = (statusColor == currentTheme.danger)
                )
            }
            val scoreBox = TextView(ctx).apply {
                text = badge
                textSize = 10.5f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(statusColor)
                gravity = Gravity.CENTER
                maxLines = 1
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 4f * dp
                    setColor(ColorUtils.blendARGB(currentTheme.surface, statusColor, if (currentTheme.isLight) 0.10f else 0.16f))
                    setStroke((1.2f * dp).toInt().coerceAtLeast(1), statusColor)
                }
            }
            val textCol = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((10 * dp).toInt(), 0, (6 * dp).toInt(), 0)
            }
            textCol.addView(TextView(ctx).apply {
                text = domain; textSize = 13.5f; setTypeface(typeface, Typeface.BOLD); setTextColor(domainTextColor)
                maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE
            })
            textCol.addView(TextView(ctx).apply {
                text = meta; textSize = 10f; typeface = Typeface.MONOSPACE; setTextColor(currentTheme.textSecondary)
                maxLines = 1; ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = (2 * dp).toInt() }
            })
            val chevron = TextView(ctx).apply {
                text = "›"
                textSize = 18f
                setTextColor(currentTheme.textTertiary)
                setPadding((4 * dp).toInt(), 0, (2 * dp).toInt(), 0)
            }
            row.addView(tvTime, LinearLayout.LayoutParams((36 * dp).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT))
            row.addView(spine, LinearLayout.LayoutParams((16 * dp).toInt(), (44 * dp).toInt()).apply { marginEnd = (6 * dp).toInt() })
            row.addView(scoreBox, LinearLayout.LayoutParams((36 * dp).toInt(), (32 * dp).toInt()))
            row.addView(textCol, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            row.addView(chevron, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            return row
        }
        val card = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            background = ThemeStyler.cardDrawable(ctx, currentTheme)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (7 * dp).toInt()
            }
            setOnClickListener { onClick() }
        }
        val leftStrip = View(ctx).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadii = floatArrayOf(12f * dp, 12f * dp, 0f, 0f, 0f, 0f, 12f * dp, 12f * dp)
                setColor(statusColor)
            }
        }
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((11 * dp).toInt(), (10 * dp).toInt(), (11 * dp).toInt(), (10 * dp).toInt())
        }
        val top = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        top.addView(TextView(ctx).apply {
            text = domain; textSize = 13f; setTypeface(typeface, Typeface.BOLD); setTextColor(domainTextColor)
            maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        top.addView(TextView(ctx).apply {
            text = badge; textSize = 9f; typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD); setTextColor(statusColor)
            setPadding((7 * dp).toInt(), (3 * dp).toInt(), (7 * dp).toInt(), (3 * dp).toInt())
            background = ThemeStyler.pillDrawable(ctx, currentTheme, ColorUtils.blendARGB(currentTheme.surface, statusColor, 0.15f), statusColor)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = (6 * dp).toInt() }
        })
        body.addView(top)
        body.addView(TextView(ctx).apply {
            text = meta; textSize = 10f; typeface = Typeface.MONOSPACE; setTextColor(currentTheme.textSecondary)
            maxLines = 1; ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = (3 * dp).toInt() }
        })
        card.addView(leftStrip, LinearLayout.LayoutParams((4 * dp).toInt(), ViewGroup.LayoutParams.MATCH_PARENT))
        card.addView(body, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        return card
    }

    companion object {
        private const val ARG_EMBEDDED = "embedded"
        fun newEmbedded(): SiteAnalysisFragment = SiteAnalysisFragment().apply {
            arguments = Bundle().apply { putBoolean(ARG_EMBEDDED, true) }
        }
    }
}
