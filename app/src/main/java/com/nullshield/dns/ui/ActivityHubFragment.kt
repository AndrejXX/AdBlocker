package com.nullshield.dns.ui

import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import kotlinx.coroutines.launch

class ActivityHubFragment : Fragment() {

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private lateinit var rootLayout: LinearLayout
    private lateinit var tvTitle: TextView
    private lateinit var segContainer: LinearLayout
    private lateinit var btnTraffic: TextView
    private lateinit var btnSiteScan: TextView
    private lateinit var childHost: FrameLayout

    private var activeSeg = SEG_TRAFFIC
    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var pendingBlockedFilter: Boolean? = null
    private var pendingScanUrl: String? = null

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        currentTheme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)
        if (savedInstanceState != null) {
            activeSeg = savedInstanceState.getInt(STATE_SEG, SEG_TRAFFIC)
        }

        rootLayout = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(currentTheme.bg)
        }

        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((16 * dp).toInt(), (14 * dp).toInt(), (16 * dp).toInt(), (6 * dp).toInt())
        }

        tvTitle = TextView(ctx).apply {
            text = getString(R.string.nav_activity)
            textSize = 21f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(currentTheme.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        segContainer = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding((3 * dp).toInt(), (3 * dp).toInt(), (3 * dp).toInt(), (3 * dp).toInt())
        }

        btnTraffic = TextView(ctx).apply {
            text = "Traffic"
            textSize = 11.5f
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((14 * dp).toInt(), (7 * dp).toInt(), (14 * dp).toInt(), (7 * dp).toInt())
            setOnClickListener { selectSegment(SEG_TRAFFIC) }
        }

        btnSiteScan = TextView(ctx).apply {
            text = "Site Scan"
            textSize = 11.5f
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((14 * dp).toInt(), (7 * dp).toInt(), (14 * dp).toInt(), (7 * dp).toInt())
            setOnClickListener { selectSegment(SEG_SITE_SCAN) }
        }

        segContainer.addView(btnTraffic)
        segContainer.addView(btnSiteScan)
        header.addView(tvTitle)
        header.addView(segContainer)
        rootLayout.addView(header)

        childHost = FrameLayout(ctx).apply {
            id = View.generateViewId()
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        rootLayout.addView(childHost)

        applyTheme(currentTheme)
        return rootLayout
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        selectSegment(activeSeg, force = true)

        pendingBlockedFilter?.let { blocked ->
            pendingBlockedFilter = null
            openTraffic(blocked)
        }
        pendingScanUrl?.let { url ->
            pendingScanUrl = null
            openSiteScan(url)
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.configStore.config.collect { cfg ->
                    val next = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                    if (next.id != currentTheme.id) {
                        currentTheme = next
                        applyTheme(next)
                    }
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_SEG, activeSeg)
    }

    fun selectSegment(seg: Int, force: Boolean = false) {
        if (!isAdded) {
            activeSeg = seg
            return
        }
        if (!force && seg == activeSeg && childFragmentManager.findFragmentByTag(tagFor(seg)) != null) {
            updateSegmentUi(currentTheme)
            return
        }
        activeSeg = seg
        val fm = childFragmentManager
        val tx = fm.beginTransaction()
        val otherSeg = if (seg == SEG_TRAFFIC) SEG_SITE_SCAN else SEG_TRAFFIC
        fm.findFragmentByTag(tagFor(otherSeg))?.let { tx.hide(it) }

        val targetTag = tagFor(seg)
        var target = fm.findFragmentByTag(targetTag)
        if (target == null) {
            target = if (seg == SEG_TRAFFIC) {
                LogsFragment.newEmbedded()
            } else {
                SiteAnalysisFragment.newEmbedded()
            }
            tx.add(childHost.id, target, targetTag)
        } else {
            tx.show(target)
        }
        tx.commitAllowingStateLoss()
        updateSegmentUi(currentTheme)
    }

    fun openTraffic(blockedOnly: Boolean) {
        if (!isAdded) {
            pendingBlockedFilter = blockedOnly
            activeSeg = SEG_TRAFFIC
            return
        }
        selectSegment(SEG_TRAFFIC, force = true)
        childFragmentManager.executePendingTransactions()
        (childFragmentManager.findFragmentByTag(tagFor(SEG_TRAFFIC)) as? LogsFragment)
            ?.applyExternalFilter(blockedOnly)
    }

    fun openSiteScan(urlOrDomain: String) {
        if (!isAdded) {
            pendingScanUrl = urlOrDomain
            activeSeg = SEG_SITE_SCAN
            return
        }
        selectSegment(SEG_SITE_SCAN, force = true)
        childFragmentManager.executePendingTransactions()
        if (urlOrDomain.isNotBlank()) {
            (childFragmentManager.findFragmentByTag(tagFor(SEG_SITE_SCAN)) as? SiteAnalysisFragment)
                ?.analyzeExternalUrl(urlOrDomain)
        }
    }

    fun handleBackPress(): Boolean {
        if (!isAdded) return false
        if (activeSeg == SEG_SITE_SCAN) {
            val siteFrag = childFragmentManager.findFragmentByTag(tagFor(SEG_SITE_SCAN)) as? SiteAnalysisFragment
            if (siteFrag != null && siteFrag.handleBackPress()) {
                return true
            }
            selectSegment(SEG_TRAFFIC)
            return true
        }
        return false
    }

    private fun applyTheme(theme: AppThemeSpec) {
        rootLayout.background = ThemeStyler.rootBackgroundDrawable(requireContext(), theme)
        tvTitle.setTextColor(theme.textPrimary)
        updateSegmentUi(theme)
    }

    private fun updateSegmentUi(theme: AppThemeSpec) {
        if (!isAdded) return
        val dp = resources.displayMetrics.density
        val radius = if (theme.isEditorial) 4f * dp else 14f * dp
        segContainer.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radius
            setColor(theme.surface)
            setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
        }
        val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
        val activeBg = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = (radius - 2f * dp).coerceAtLeast(2f * dp)
            setColor(theme.accent)
        }
        val isTraffic = (activeSeg == SEG_TRAFFIC)
        btnTraffic.background = if (isTraffic) activeBg else null
        btnTraffic.setTextColor(if (isTraffic) onAccent else theme.textSecondary)
        btnSiteScan.background = if (!isTraffic) activeBg.constantState?.newDrawable()?.mutate() ?: activeBg else null
        btnSiteScan.setTextColor(if (!isTraffic) onAccent else theme.textSecondary)
    }

    private fun tagFor(seg: Int): String = if (seg == SEG_TRAFFIC) "child_traffic" else "child_site_scan"

    companion object {
        const val SEG_TRAFFIC = 0
        const val SEG_SITE_SCAN = 1
        private const val STATE_SEG = "activity_hub_seg"
    }
}
