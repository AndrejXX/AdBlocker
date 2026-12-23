package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.View
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import kotlin.math.cos
import kotlin.math.sin

class RiskGaugeView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var safetyScore: Int = 100
    private var theme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)

    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val tickPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val scorePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
    }
    private val slashPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.NORMAL)
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
    }
    private val arcRect = RectF()

    fun setSafety(score: Int, spec: AppThemeSpec) {
        safetyScore = score.coerceIn(0, 100)
        theme = spec
        invalidate()
    }

    fun setRisk(riskScore: Int, spec: AppThemeSpec) {
        setSafety(100 - riskScore, spec)
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val dp = resources.displayMetrics.density
        val defaultSize = (110 * dp).toInt()
        val w = resolveSize(defaultSize, widthMeasureSpec)
        val h = resolveSize(defaultSize, heightMeasureSpec)
        setMeasuredDimension(w, h)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val dp = resources.displayMetrics.density
        val strokeW = 5.5f * dp
        val outerPad = strokeW * 0.9f
        val size = minOf(w, h) - outerPad * 2f
        if (size <= 0f) return

        val cx = w / 2f
        val cy = h / 2f
        val r = size / 2f
        arcRect.set(cx - r, cy - r, cx + r, cy + r)

        val activeColor = when {
            safetyScore >= 85 -> theme.accent
            safetyScore >= 65 -> ColorUtils.blendARGB(theme.accent, theme.warning, 0.45f)
            safetyScore >= 40 -> theme.warning
            else -> theme.danger
        }

        // Subtle inner radial tick ring (48 ticks)
        val tickOuter = r - 6.5f * dp
        val tickInner = r - 11.5f * dp
        tickPaint.strokeWidth = 1.0f * dp
        val activeTicks = ((safetyScore / 100f) * 48f).toInt().coerceIn(0, 48)
        for (i in 0 until 48) {
            val deg = -90.0 + i * (360.0 / 48.0)
            val rad = Math.toRadians(deg)
            val cosA = cos(rad).toFloat()
            val sinA = sin(rad).toFloat()
            tickPaint.color = if (i < activeTicks) {
                ColorUtils.setAlphaComponent(activeColor, 85)
            } else {
                ColorUtils.setAlphaComponent(theme.outline, 95)
            }
            canvas.drawLine(
                cx + tickInner * cosA, cy + tickInner * sinA,
                cx + tickOuter * cosA, cy + tickOuter * sinA,
                tickPaint
            )
        }

        // Full circular track
        trackPaint.strokeWidth = strokeW
        trackPaint.color = ColorUtils.setAlphaComponent(theme.outline, 130)
        canvas.drawArc(arcRect, -90f, 360f, false, trackPaint)

        // Active score arc
        val sweep = (360f * (safetyScore.coerceAtLeast(2) / 100f)).coerceAtMost(360f)
        arcPaint.strokeWidth = strokeW
        arcPaint.color = activeColor
        canvas.drawArc(arcRect, -90f, sweep, false, arcPaint)

        // Score number + /100 + SAFETY SCORE
        scorePaint.textSize = 24f * dp
        scorePaint.color = theme.textPrimary
        canvas.drawText(safetyScore.toString(), cx, cy + 2f * dp, scorePaint)

        slashPaint.textSize = 9.5f * dp
        slashPaint.color = theme.textSecondary
        canvas.drawText("/100", cx, cy + 14.5f * dp, slashPaint)

        labelPaint.textSize = 6.8f * dp
        labelPaint.color = theme.textTertiary
        canvas.drawText("SAFETY SCORE", cx, cy + 24.5f * dp, labelPaint)
    }
}
