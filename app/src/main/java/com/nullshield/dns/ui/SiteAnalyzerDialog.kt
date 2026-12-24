package com.nullshield.dns.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.engine.SiteForensicsEngine
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.ZoomableFrameLayout
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

object SiteAnalyzerDialog {

    fun show(context: Context, app: NullShieldApp, prefill: String = "", startActiveProbe: Boolean = false) {
        val theme = AppThemeCatalog.resolveEffective(context, app.configStore.current)
        val dp = context.resources.displayMetrics.density
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        var useActiveProbe = startActiveProbe

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (15 * dp).toInt()
            setPadding(pad, pad, pad, pad)
            background = if (theme.isEditorial) {
                ThemeStyler.editorialDialogDrawable(context, theme)
            } else {
                val bg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 20f * dp
                    setColor(bg)
                    setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 185))
                }
            }
        }

        val headerRow = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        headerRow.addView(TextView(context).apply {
            text = "Site Forensics"
            textSize = 17f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        val btnModeToggle = TextView(context).apply {
            textSize = 9.5f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
        }
        fun refreshModePill() {
            val col = if (useActiveProbe) theme.warning else theme.info
            btnModeToggle.text = if (useActiveProbe) "ACTIVE PROBE" else "STEALTH (SAFE)"
            btnModeToggle.setTextColor(col)
            btnModeToggle.background = ThemeStyler.pillDrawable(context, theme, ColorUtils.blendARGB(theme.surface, col, 0.16f), col)
        }
        refreshModePill()
        btnModeToggle.setOnClickListener {
            useActiveProbe = !useActiveProbe
            refreshModePill()
        }
        headerRow.addView(btnModeToggle)
        root.addView(headerRow)

        val inputRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (9 * dp).toInt()
            }
        }
        val etDomain = EditText(context).apply {
            hint = "Enter URL or domain…"
            setText(prefill)
            setSingleLine(true)
            setTextColor(theme.textPrimary)
            setHintTextColor(theme.textTertiary)
            textSize = 13f
            setPadding((11 * dp).toInt(), (9 * dp).toInt(), (11 * dp).toInt(), (9 * dp).toInt())
            background = ThemeStyler.inputDrawable(context, theme)
        }
        val btnScan = TextView(context).apply {
            text = "SCAN"
            textSize = 11f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
            setTextColor(onAccent)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
            background = GradientDrawable().apply { shape = GradientDrawable.RECTANGLE; cornerRadius = if (theme.isEditorial) 3f * dp else 11f * dp; setColor(theme.accent) }
        }
        inputRow.addView(etDomain, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        inputRow.addView(btnScan, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = (8 * dp).toInt() })
        root.addView(inputRow)

        val progress = ProgressBar(context).apply { visibility = View.GONE; setPadding(0, (16 * dp).toInt(), 0, (8 * dp).toInt()) }
        root.addView(progress, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.CENTER_HORIZONTAL })

        val reportBox = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(context).apply {
            visibility = View.GONE
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(reportBox)
        }
        val maxH = (context.resources.displayMetrics.heightPixels * 0.62f).toInt()
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, maxH).apply { topMargin = (10 * dp).toInt() })

        val btnClose = TextView(context).apply {
            text = "Close"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((20 * dp).toInt(), (9 * dp).toInt(), (20 * dp).toInt(), (9 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE; cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp; setColor(theme.surfaceVariant); setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        root.addView(btnClose, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.END; topMargin = (10 * dp).toInt()
        })

        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, root)
        val dialog = MaterialAlertDialogBuilder(context).setView(zoomRoot).create()
        zoomRoot.attachBackReset(dialog)
        btnClose.setOnClickListener { dialog.dismiss() }
        dialog.setOnDismissListener { scope.cancel() }

        fun runScan(activeFlag: Boolean) {
            val raw = etDomain.text?.toString()?.trim().orEmpty()
            if (raw.isEmpty()) {
                Toast.makeText(context, "Enter a URL or domain", Toast.LENGTH_SHORT).show()
                return
            }
            useActiveProbe = activeFlag
            refreshModePill()
            progress.visibility = View.VISIBLE
            scroll.visibility = View.GONE
            scope.launch {
                val prev = withContext(Dispatchers.IO) {
                    val cleaned = raw.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore("?")
                    app.siteHistoryStore.findLatestForDomain(cleaned)
                }
                val report = withContext(Dispatchers.IO) {
                    SiteForensicsEngine.analyze(app, raw, activeProbe = activeFlag, previousReport = prev)
                }
                progress.visibility = View.GONE
                if (report == null) {
                    Toast.makeText(context, "Invalid URL or domain", Toast.LENGTH_SHORT).show()
                    return@launch
                }
                withContext(Dispatchers.IO) { app.siteHistoryStore.save(report) }
                scroll.visibility = View.VISIBLE
                scroll.scrollTo(0, 0)
                SiteReportViewRenderer.renderInto(
                    context = context,
                    container = reportBox,
                    app = app,
                    report = report,
                    theme = theme,
                    onRescanRequested = { nextActive -> runScan(nextActive) }
                )
            }
        }

        btnScan.setOnClickListener { runScan(useActiveProbe) }
        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setLayout((context.resources.displayMetrics.widthPixels * 0.94f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        if (prefill.isNotBlank()) runScan(useActiveProbe)
    }
}
