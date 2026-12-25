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

class ProtectionHubFragment : Fragment() {

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private lateinit var rootLayout: LinearLayout
    private lateinit var tvTitle: TextView
    private lateinit var segContainer: LinearLayout
    private lateinit var segButtons: List<TextView>
    private lateinit var childHost: FrameLayout

    private var activeSeg = SEG_SHIELD
    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val ctx = requireContext()
        val dp = ctx.resources.displayMetrics.density
        currentTheme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)
        if (savedInstanceState != null) {
            activeSeg = savedInstanceState.getInt(STATE_SEG, SEG_SHIELD).coerceIn(0, 2)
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
            orientation = LinearLayout.VERTICAL
            setPadding((16 * dp).toInt(), (14 * dp).toInt(), (16 * dp).toInt(), (6 * dp).toInt())
        }

        tvTitle = TextView(ctx).apply {
            text = getString(R.string.nav_protection)
            textSize = 21f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(currentTheme.textPrimary)
        }
        header.addView(tvTitle)

        segContainer = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding((3 * dp).toInt(), (3 * dp).toInt(), (3 * dp).toInt(), (3 * dp).toInt())
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (10 * dp).toInt()
            }
        }

        val labels = listOf("Shield", "Apps", "Rules")
        segButtons = labels.mapIndexed { idx, label ->
            TextView(ctx).apply {
                text = label
                textSize = 12f
                setTypeface(typeface, Typeface.BOLD)
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                setPadding(0, (8 * dp).toInt(), 0, (8 * dp).toInt())
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener { selectSegment(idx) }
            }
        }
        segButtons.forEach { segContainer.addView(it) }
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

    fun openApps() {
        selectSegment(SEG_APPS, force = true)
    }

    fun selectSegment(seg: Int, force: Boolean = false) {
        val clamped = seg.coerceIn(0, 2)
        if (!isAdded) {
            activeSeg = clamped
            return
        }
        if (!force && clamped == activeSeg && childFragmentManager.findFragmentByTag(tagFor(clamped)) != null) {
            updateSegmentUi(currentTheme)
            return
        }
        activeSeg = clamped
        val fm = childFragmentManager
        val tx = fm.beginTransaction()
        for (i in 0..2) {
            if (i != clamped) fm.findFragmentByTag(tagFor(i))?.let { tx.hide(it) }
        }
        val targetTag = tagFor(clamped)
        var target = fm.findFragmentByTag(targetTag)
        if (target == null) {
            target = when (clamped) {
                SEG_SHIELD -> FiltersFragment.newEmbedded()
                SEG_APPS -> RulesFragment.newEmbeddedApps()
                else -> RulesFragment.newEmbeddedRules()
            }
            tx.add(childHost.id, target, targetTag)
        } else {
            tx.show(target)
        }
        tx.commitAllowingStateLoss()
        updateSegmentUi(currentTheme)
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
        segButtons.forEachIndexed { idx, btn ->
            val selected = (idx == activeSeg)
            btn.background = if (selected) {
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = (radius - 2f * dp).coerceAtLeast(2f * dp)
                    setColor(theme.accent)
                }
            } else null
            btn.setTextColor(if (selected) onAccent else theme.textSecondary)
        }
    }

    private fun tagFor(seg: Int): String = when (seg) {
        SEG_SHIELD -> "prot_shield"
        SEG_APPS -> "prot_apps"
        else -> "prot_rules"
    }

    companion object {
        const val SEG_SHIELD = 0
        const val SEG_APPS = 1
        const val SEG_RULES = 2
        private const val STATE_SEG = "protection_hub_seg"
    }
}
