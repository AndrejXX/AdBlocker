package com.nullshield.dns.ui.theme

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.Outline
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import java.util.WeakHashMap
import androidx.core.content.ContextCompat
import android.view.MotionEvent
import android.text.TextWatcher
import android.text.Editable
import android.annotation.SuppressLint
import android.widget.ImageButton
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import com.google.android.material.button.MaterialButton
import com.google.android.material.chip.Chip
import com.google.android.material.materialswitch.MaterialSwitch
import com.nullshield.dns.R

object ThemeStyler {

    fun cardDrawable(context: Context, theme: AppThemeSpec): Drawable {
        val dp = context.resources.displayMetrics.density
        if (theme.isEditorial) {
            return GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 2f * dp
                setColor(theme.surface)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        if (theme.isCrossHatch) {
            return CrossHatchCardDrawable(
                fillColor = theme.surface,
                strokeColor = theme.outline,
                hatchColor = ColorUtils.setAlphaComponent(theme.textPrimary, if (theme.isLight) 20 else 24),
                cornerPx = theme.cardCornerDp * dp,
                strokePx = (theme.cardStrokeDp * dp).coerceAtLeast(1.5f),
                stepPx = 7f * dp,
                doubleBorder = true
            )
        }
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = theme.cardCornerDp * dp
            setColor(theme.surface)
            setStroke((theme.cardStrokeDp * dp).toInt().coerceAtLeast(1), theme.outline)
        }
    }

    fun warningCardDrawable(context: Context, theme: AppThemeSpec): GradientDrawable {
        val dp = context.resources.displayMetrics.density
        val warnBg = if (theme.isLight) {
            ColorUtils.blendARGB(theme.surface, theme.warning, 0.10f)
        } else {
            ColorUtils.blendARGB(theme.surface, theme.warning, 0.14f)
        }
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = theme.cardCornerDp * dp
            setColor(warnBg)
            setStroke((theme.cardStrokeDp * dp).toInt().coerceAtLeast(1), theme.warning)
        }
    }

    fun inputDrawable(context: Context, theme: AppThemeSpec): GradientDrawable {
        val dp = context.resources.displayMetrics.density
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 2f * dp else (theme.cardCornerDp * 0.65f).coerceIn(4f, 12f) * dp
            setColor(theme.surfaceVariant)
            setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
        }
    }

    fun pillDrawable(context: Context, theme: AppThemeSpec, fillColor: Int = theme.surfaceVariant, strokeColor: Int = theme.outline): Drawable {
        val dp = context.resources.displayMetrics.density
        if (theme.isEditorial) {
            return GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 3f * dp
                setColor(fillColor)
                setStroke((1f * dp).toInt().coerceAtLeast(1), strokeColor)
            }
        }
        if (theme.isCrossHatch) {
            return CrossHatchCardDrawable(
                fillColor = fillColor,
                strokeColor = strokeColor,
                hatchColor = ColorUtils.setAlphaComponent(strokeColor, if (theme.isLight) 28 else 32),
                cornerPx = theme.pillCornerDp * dp,
                strokePx = (1.25f * dp).coerceAtLeast(1.5f),
                stepPx = 5.5f * dp,
                doubleBorder = false
            )
        }
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = theme.pillCornerDp * dp
            setColor(fillColor)
            setStroke((1f * dp).toInt().coerceAtLeast(1), strokeColor)
        }
    }

    fun capsuleDrawable(context: Context, theme: AppThemeSpec): Drawable {
        val dp = context.resources.displayMetrics.density
        if (theme.isEditorial) {
            return EditorialTopBorderDrawable(
                bgColor = theme.capsuleBg,
                borderColor = theme.outline,
                borderHeightPx = (1f * dp).coerceAtLeast(1f)
            )
        }
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = theme.pillCornerDp * dp
            setColor(theme.capsuleBg)
            setStroke((1.2f * dp).toInt().coerceAtLeast(1), theme.outline)
        }
    }


    fun editorialRowDividerDrawable(context: Context, theme: AppThemeSpec, bgColor: Int = Color.TRANSPARENT): Drawable {
        val dp = context.resources.displayMetrics.density
        return EditorialBottomLineDrawable(
            bgColor = bgColor,
            lineColor = theme.outlineSubtle,
            lineHeightPx = (1f * dp).coerceAtLeast(1f)
        )
    }

    fun editorialTabDrawable(context: Context, theme: AppThemeSpec, active: Boolean): Drawable {
        val dp = context.resources.displayMetrics.density
        return EditorialBottomLineDrawable(
            bgColor = Color.TRANSPARENT,
            lineColor = if (active) theme.textPrimary else Color.TRANSPARENT,
            lineHeightPx = if (active) (2f * dp).coerceAtLeast(2f) else 0f
        )
    }

    fun editorialDialogDrawable(context: Context, theme: AppThemeSpec): Drawable {
        val dp = context.resources.displayMetrics.density
        val bg = if (theme.isLight) theme.bg else theme.surface
        return EditorialWindowDrawable(
            bgColor = bg,
            borderColor = theme.outline,
            topAccentColor = Color.TRANSPARENT,
            cornerPx = 4f * dp,
            borderPx = (1f * dp).coerceAtLeast(1f),
            topAccentPx = 0f
        )
    }

    fun rootBackgroundDrawable(context: Context, theme: AppThemeSpec): Drawable {
        val dp = context.resources.displayMetrics.density
        if (theme.isCrossHatch) {
            return CrossHatchPaperDrawable(
                bgColor = theme.bg,
                hatchColor = ColorUtils.setAlphaComponent(theme.textPrimary, if (theme.isLight) 14 else 16),
                stepPx = 14f * dp
            )
        }
        if (!theme.showGridBg) {
            return GradientDrawable().apply { setColor(theme.bg) }
        }
        return TacticalGridDrawable(
            bgColor = theme.bg,
            gridColor = ColorUtils.setAlphaComponent(theme.outline, if (theme.isLight) 65 else 55),
            stepPx = 28f * dp
        )
    }

    fun styleSwitch(sw: MaterialSwitch, theme: AppThemeSpec) {
        sw.setTextColor(theme.textPrimary)
        val thumbStates = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(-android.R.attr.state_checked)
        )
        val thumbColors = intArrayOf(
            if (isColorBright(theme.accent)) 0xFF0B1117.toInt() else 0xFFFFFFFF.toInt(),
            theme.textSecondary
        )
        val trackColors = intArrayOf(
            theme.accent,
            theme.surfaceVariant
        )
        sw.thumbTintList = ColorStateList(thumbStates, thumbColors)
        sw.trackTintList = ColorStateList(thumbStates, trackColors)
        sw.trackDecorationTintList = ColorStateList.valueOf(theme.outline)
    }

    fun styleChip(chip: Chip, theme: AppThemeSpec, activeColor: Int = theme.accent) {
        val effActive = activeColor
        val states = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(-android.R.attr.state_checked)
        )
        val bgColors = intArrayOf(
            if (theme.isEditorial) theme.surfaceVariant else ColorUtils.blendARGB(theme.surface, effActive, if (theme.isLight) 0.16f else 0.22f),
            theme.surface
        )
        val strokeColors = intArrayOf(effActive, theme.outline)
        chip.chipBackgroundColor = ColorStateList(states, bgColors)
        chip.chipStrokeColor = ColorStateList(states, strokeColors)
        chip.checkedIconTint = ColorStateList.valueOf(effActive)
        chip.setTextColor(
            ColorStateList(
                states,
                intArrayOf(if (theme.isEditorial) theme.textPrimary else effActive, if (theme.isEditorial) theme.textSecondary else theme.textPrimary)
            )
        )
    }

    fun styleOutlinedButton(btn: MaterialButton, theme: AppThemeSpec, tintColor: Int = theme.textPrimary, strokeColor: Int = theme.outline) {
        btn.setTextColor(tintColor)
        btn.strokeColor = ColorStateList.valueOf(strokeColor)
        btn.backgroundTintList = ColorStateList.valueOf(Color.TRANSPARENT)
        btn.cornerRadius = ((if (theme.isEditorial) 3f else (theme.cardCornerDp * 0.65f).coerceIn(4f, 14f)) * btn.resources.displayMetrics.density).toInt()
    }

    fun styleFilledButton(btn: MaterialButton, theme: AppThemeSpec, fillColor: Int) {
        val dp = btn.resources.displayMetrics.density
        btn.backgroundTintList = ColorStateList.valueOf(theme.surfaceVariant)
        btn.strokeColor = ColorStateList.valueOf(theme.outline)
        btn.strokeWidth = (1f * dp).toInt().coerceAtLeast(1)
        btn.cornerRadius = ((if (theme.isEditorial) 3f else (theme.cardCornerDp * 0.65f).coerceIn(4f, 14f)) * dp).toInt()
        btn.setTextColor(theme.textPrimary)
        btn.iconTint = ColorStateList.valueOf(theme.textPrimary)
    }

    private val searchClearWatchers = WeakHashMap<EditText, TextWatcher>()

    fun styleEditText(et: EditText, theme: AppThemeSpec) {
        et.background = inputDrawable(et.context, theme)
        et.setTextColor(theme.textPrimary)
        et.setHintTextColor(theme.textTertiary)
    }

    @SuppressLint("ClickableViewAccessibility")
    fun attachSearchClearButton(et: EditText, theme: AppThemeSpec) {
        val ctx = et.context
        val dp = ctx.resources.displayMetrics.density
        val iconSize = (18 * dp).toInt()
        val clearDrawable = ContextCompat.getDrawable(ctx, R.drawable.ic_clear)?.mutate()?.apply {
            setTint(theme.textSecondary)
            setBounds(0, 0, iconSize, iconSize)
        }

        fun updateIcon() {
            val hasText = !et.text.isNullOrEmpty()
            et.setCompoundDrawablesRelative(null, null, if (hasText) clearDrawable else null, null)
            et.compoundDrawablePadding = (6 * dp).toInt()
        }

        searchClearWatchers[et]?.let { et.removeTextChangedListener(it) }
        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) = updateIcon()
        }
        searchClearWatchers[et] = watcher
        et.addTextChangedListener(watcher)
        updateIcon()

        et.setOnTouchListener { v, event ->
            if (event.action == MotionEvent.ACTION_UP && !et.text.isNullOrEmpty()) {
                val endDrawable = et.compoundDrawablesRelative[2]
                if (endDrawable != null) {
                    val touchZone = (et.paddingEnd + endDrawable.bounds.width() + (16 * dp).toInt())
                    val isRtl = et.layoutDirection == View.LAYOUT_DIRECTION_RTL
                    val hit = if (isRtl) event.x <= touchZone else event.x >= (et.width - touchZone)
                    if (hit) {
                        et.text?.clear()
                        v.performClick()
                        return@setOnTouchListener true
                    }
                }
            }
            false
        }
    }

    /**
     * Recursively re-skins a Fragment/Activity view hierarchy so Dark, White, and Gray themes
     * automatically style cards, dividers, inputs, switches, chips, buttons, and text colors.
     */
    fun applyToHierarchy(root: View, theme: AppThemeSpec, applyRootBackground: Boolean = true) {
        val ctx = root.context
        if (applyRootBackground) {
            root.background = rootBackgroundDrawable(ctx, theme)
        }
        walk(root, theme, isRoot = true)
    }

    private fun walk(view: View, theme: AppThemeSpec, isRoot: Boolean) {
        val ctx = view.context

        // Re-skin tagged or recognizable card containers
        if (!isRoot) {
            val tag = view.tag as? String
            when (tag) {
                "card" -> view.background = cardDrawable(ctx, theme)
                "card_warning" -> view.background = warningCardDrawable(ctx, theme)
                "divider" -> view.setBackgroundColor(theme.outlineSubtle)
                "pill" -> view.background = pillDrawable(ctx, theme)
            }
        }

        when (view) {
            is MaterialSwitch -> styleSwitch(view, theme)
            is Chip -> {
                val activeTint = when (view.id) {
                    R.id.chipFilterBlocked, R.id.chipTabBlacklist, R.id.chipCatSecurity -> theme.danger
                    R.id.chipProfileStrict, R.id.chipCatTelemetry -> theme.warning
                    R.id.chipProfileCustom, R.id.chipTabApps, R.id.chipCatAds, R.id.chipFilterUrls -> theme.info
                    R.id.chipTabRewrites, R.id.chipCatSpecialty -> if (theme.isEditorial) theme.info else theme.accentSecondary
                    else -> theme.accent
                }
                styleChip(view, theme, activeTint)
            }
            is EditText -> styleEditText(view, theme)
            is MaterialButton -> {
                when (view.id) {
                    R.id.btnSyncNow, R.id.btnAddDomain, R.id.btnUnlockNow -> styleFilledButton(view, theme, theme.accent)
                    R.id.btnAddRewrite -> styleFilledButton(view, theme, if (theme.isEditorial) theme.info else theme.accentSecondary)
                    R.id.btnOpenNetworkSettings, R.id.btnDisableBatteryOptHome -> styleOutlinedButton(view, theme, theme.warning, theme.warning)
                    R.id.btnStormBlockApp -> styleOutlinedButton(view, theme, theme.danger, theme.danger)
                    R.id.btnResumeNow, R.id.btnHealthCheck -> styleOutlinedButton(view, theme, theme.accent, theme.outline)
                    R.id.btnOverlapReport -> styleOutlinedButton(view, theme, if (theme.isEditorial) theme.info else theme.accentSecondary, theme.outline)
                    R.id.btnAddCustomSource, R.id.btnOpenRuleTester -> styleOutlinedButton(view, theme, theme.info, theme.outline)
                    R.id.btnViewCrashLog -> view.setTextColor(theme.warning)
                    else -> styleOutlinedButton(view, theme, theme.textPrimary, theme.outline)
                }
            }
            is ImageButton -> {
                if (view.id == R.id.btnClearLog || view.id == R.id.btnClearRulesList) {
                    view.background = pillDrawable(ctx, theme)
                    view.setColorFilter(theme.textSecondary)
                } else {
                    view.setColorFilter(theme.textSecondary)
                }
            }
            is TextView -> {
                val tag = view.tag as? String
                when (tag) {
                    "title" -> {
                        view.setTextColor(theme.textPrimary)
                        view.typeface = if (theme.useMonospaceHeaders) Typeface.MONOSPACE else Typeface.DEFAULT_BOLD
                    }
                    "section" -> {
                        view.setTextColor(theme.textSecondary)
                        view.typeface = if (theme.useMonospaceHeaders) Typeface.MONOSPACE else Typeface.DEFAULT_BOLD
                    }
                    "primary" -> view.setTextColor(theme.textPrimary)
                    "secondary" -> view.setTextColor(theme.textSecondary)
                    "tertiary" -> view.setTextColor(theme.textTertiary)
                    "accent" -> view.setTextColor(theme.accent)
                    "danger" -> view.setTextColor(theme.danger)
                    "warning" -> view.setTextColor(theme.warning)
                    "info" -> view.setTextColor(theme.info)
                    "pill_text" -> {
                        view.background = pillDrawable(ctx, theme)
                        view.setTextColor(theme.textPrimary)
                    }
                    "pill_accent" -> {
                        view.background = pillDrawable(ctx, theme)
                        view.setTextColor(theme.accent)
                    }
                    "pill_info" -> {
                        view.background = pillDrawable(ctx, theme)
                        view.setTextColor(theme.info)
                    }
                    "pill_danger" -> {
                        view.background = pillDrawable(ctx, theme)
                        view.setTextColor(theme.danger)
                    }
                    else -> {
                        // Fallback for untagged static TextViews (e.g. setting row titles/subtitles)
                        if (view.textSize >= 12.5f * ctx.resources.displayMetrics.scaledDensity) {
                            view.setTextColor(theme.textPrimary)
                        } else if (view.textSize >= 10.5f * ctx.resources.displayMetrics.scaledDensity) {
                            view.setTextColor(theme.textSecondary)
                        }
                    }
                }
            }
        }

        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                walk(view.getChildAt(i), theme, isRoot = false)
            }
        }
    }

    fun isColorBright(color: Int): Boolean {
        val luminance = ColorUtils.calculateLuminance(color)
        return luminance > 0.55
    }

    private class TacticalGridDrawable(
        private val bgColor: Int,
        private val gridColor: Int,
        private val stepPx: Float
    ) : Drawable() {
        private val bgPaint = Paint().apply { color = bgColor; style = Paint.Style.FILL }
        private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = gridColor
            strokeWidth = 1f
            style = Paint.Style.STROKE
        }

        override fun draw(canvas: Canvas) {
            val b = bounds
            canvas.drawRect(b, bgPaint)
            var x = b.left.toFloat()
            while (x < b.right) {
                canvas.drawLine(x, b.top.toFloat(), x, b.bottom.toFloat(), linePaint)
                x += stepPx
            }
            var y = b.top.toFloat()
            while (y < b.bottom) {
                canvas.drawLine(b.left.toFloat(), y, b.right.toFloat(), y, linePaint)
                y += stepPx
            }
        }

        override fun setAlpha(alpha: Int) {
            bgPaint.alpha = alpha
            linePaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            bgPaint.colorFilter = colorFilter
            linePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.OPAQUE
    }

    private class CrossHatchCardDrawable(
        private val fillColor: Int,
        private val strokeColor: Int,
        private val hatchColor: Int,
        private val cornerPx: Float,
        private val strokePx: Float,
        private val stepPx: Float,
        private val doubleBorder: Boolean
    ) : Drawable() {
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = fillColor; style = Paint.Style.FILL }
        private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = strokeColor; style = Paint.Style.STROKE; strokeWidth = strokePx }
        private val innerStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ColorUtils.setAlphaComponent(strokeColor, 110)
            style = Paint.Style.STROKE
            strokeWidth = (strokePx * 0.6f).coerceAtLeast(1f)
        }
        private val hatchPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = hatchColor; style = Paint.Style.STROKE; strokeWidth = 1f }
        private val rect = RectF()
        private val innerRect = RectF()
        private val clipPath = Path()

        override fun draw(canvas: Canvas) {
            val b = bounds
            if (b.width() <= 0 || b.height() <= 0) return
            val inset = strokePx * 0.6f
            rect.set(b.left + inset, b.top + inset, b.right - inset, b.bottom - inset)
            val r = cornerPx.coerceAtMost(minOf(rect.width(), rect.height()) / 2f)

            canvas.drawRoundRect(rect, r, r, fillPaint)

            // Fine cross-hatch pen strokes clipped inside card
            canvas.save()
            clipPath.reset()
            clipPath.addRoundRect(rect, r, r, Path.Direction.CW)
            canvas.clipPath(clipPath)
            val w = rect.width()
            val h = rect.height()
            val span = w + h
            var d = -h
            while (d < span) {
                canvas.drawLine(rect.left + d, rect.top, rect.left + d - h, rect.bottom, hatchPaint)
                d += stepPx
            }
            // Subtle opposite hatch near corners/edges for engraved depth
            var d2 = -h
            while (d2 < span) {
                canvas.drawLine(rect.left + d2, rect.bottom, rect.left + d2 - h, rect.top, hatchPaint)
                d2 += stepPx * 2.1f
            }
            canvas.restore()

            canvas.drawRoundRect(rect, r, r, strokePaint)
            if (doubleBorder && rect.width() > 24f && rect.height() > 24f) {
                val in2 = strokePx * 2.2f
                innerRect.set(rect.left + in2, rect.top + in2, rect.right - in2, rect.bottom - in2)
                canvas.drawRoundRect(innerRect, (r - in2).coerceAtLeast(2f), (r - in2).coerceAtLeast(2f), innerStrokePaint)
            }
        }

        override fun setAlpha(alpha: Int) {
            fillPaint.alpha = alpha
            strokePaint.alpha = alpha
            hatchPaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            fillPaint.colorFilter = colorFilter
            strokePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }

    private class CrossHatchPaperDrawable(
        private val bgColor: Int,
        private val hatchColor: Int,
        private val stepPx: Float
    ) : Drawable() {
        private val bgPaint = Paint().apply { color = bgColor; style = Paint.Style.FILL }
        private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = hatchColor; strokeWidth = 1f; style = Paint.Style.STROKE }

        override fun draw(canvas: Canvas) {
            val b = bounds
            canvas.drawRect(b, bgPaint)
            val w = b.width().toFloat()
            val h = b.height().toFloat()
            if (w <= 0f || h <= 0f) return
            var d = -h
            while (d < w + h) {
                canvas.drawLine(b.left + d, b.top.toFloat(), b.left + d - h, b.bottom.toFloat(), linePaint)
                d += stepPx
            }
            var y = b.top.toFloat()
            while (y < b.bottom) {
                canvas.drawLine(b.left.toFloat(), y, b.right.toFloat(), y, linePaint)
                y += stepPx * 2.5f
            }
        }

        override fun setAlpha(alpha: Int) {
            bgPaint.alpha = alpha
            linePaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            bgPaint.colorFilter = colorFilter
            linePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.OPAQUE
    }

    private class EditorialTopBorderDrawable(
        private val bgColor: Int,
        private val borderColor: Int,
        private val borderHeightPx: Float
    ) : Drawable() {
        private val bgPaint = Paint().apply { color = bgColor; style = Paint.Style.FILL }
        private val linePaint = Paint().apply { color = borderColor; style = Paint.Style.FILL }

        override fun draw(canvas: Canvas) {
            val b = bounds
            canvas.drawRect(b, bgPaint)
            canvas.drawRect(b.left.toFloat(), b.top.toFloat(), b.right.toFloat(), b.top + borderHeightPx, linePaint)
        }

        override fun setAlpha(alpha: Int) {
            bgPaint.alpha = alpha
            linePaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            bgPaint.colorFilter = colorFilter
            linePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.OPAQUE
    }

    private class EditorialBottomLineDrawable(
        private val bgColor: Int,
        private val lineColor: Int,
        private val lineHeightPx: Float
    ) : Drawable() {
        private val bgPaint = Paint().apply { color = bgColor; style = Paint.Style.FILL }
        private val linePaint = Paint().apply { color = lineColor; style = Paint.Style.FILL }

        override fun draw(canvas: Canvas) {
            val b = bounds
            if (bgColor != Color.TRANSPARENT) canvas.drawRect(b, bgPaint)
            if (lineHeightPx > 0f && lineColor != Color.TRANSPARENT) {
                canvas.drawRect(b.left.toFloat(), b.bottom - lineHeightPx, b.right.toFloat(), b.bottom.toFloat(), linePaint)
            }
        }

        override fun setAlpha(alpha: Int) {
            bgPaint.alpha = alpha
            linePaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            bgPaint.colorFilter = colorFilter
            linePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }

    private class EditorialWindowDrawable(
        private val bgColor: Int,
        private val borderColor: Int,
        private val topAccentColor: Int,
        private val cornerPx: Float,
        private val borderPx: Float,
        private val topAccentPx: Float
    ) : Drawable() {
        private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = bgColor; style = Paint.Style.FILL }
        private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = borderColor; style = Paint.Style.STROKE; strokeWidth = borderPx }
        private val accentPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = topAccentColor; style = Paint.Style.FILL }
        private val rect = RectF()
        private val clipPath = Path()

        override fun draw(canvas: Canvas) {
            val b = bounds
            if (b.width() <= 0 || b.height() <= 0) return
            val inset = borderPx * 0.5f
            rect.set(b.left + inset, b.top + inset, b.right - inset, b.bottom - inset)
            canvas.save()
            clipPath.reset()
            clipPath.addRoundRect(rect, cornerPx, cornerPx, Path.Direction.CW)
            canvas.clipPath(clipPath)
            canvas.drawRect(rect, bgPaint)
            canvas.drawRect(rect.left, rect.top, rect.right, rect.top + topAccentPx, accentPaint)
            canvas.restore()
            canvas.drawRoundRect(rect, cornerPx, cornerPx, strokePaint)
        }

        override fun getOutline(outline: Outline) {
            val b = bounds
            if (b.width() > 0 && b.height() > 0) {
                outline.setRoundRect(b, cornerPx)
            }
        }

        override fun setAlpha(alpha: Int) {
            bgPaint.alpha = alpha
            strokePaint.alpha = alpha
            accentPaint.alpha = alpha
        }

        override fun setColorFilter(colorFilter: ColorFilter?) {
            bgPaint.colorFilter = colorFilter
            strokePaint.colorFilter = colorFilter
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }
}
