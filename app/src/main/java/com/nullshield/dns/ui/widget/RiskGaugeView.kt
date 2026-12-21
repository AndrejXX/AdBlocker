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
    private val scorePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
    }
    private val denomPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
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
        val defaultW = (118 * dp).toInt()
        val defaultH = (86 * dp).toInt()
        val w = resolveSize(defaultW, widthMeasureSpec)
        val h = resolveSize(defaultH, heightMeasureSpec)
        setMeasuredDimension(w, h)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val dp = resources.displayMetrics.density
        val strokeW = 9.5f * dp
        val pad = strokeW * 0.7f
        val diameter = minOf(w - pad * 2f, (h - pad) * 1.62f)
        val cx = w / 2f
        val cy = h * 0.74f
        val r = diameter / 2f
        arcRect.set(cx - r, cy - r, cx + r, cy + r)

        // Background horseshoe track (220 deg)
        trackPaint.strokeWidth = strokeW
        trackPaint.color = ColorUtils.setAlphaComponent(theme.outline, 130)
        canvas.drawArc(arcRect, 160f, 220f, false, trackPaint)

        val activeColor = when {
            safetyScore >= 85 -> theme.accent
            safetyScore >= 65 -> ColorUtils.blendARGB(theme.accent, theme.warning, 0.45f)
            safetyScore >= 40 -> theme.warning
            else -> theme.danger
        }

        val sweep = (220f * (safetyScore.coerceAtLeast(3) / 100f)).coerceAtMost(220f)
        arcPaint.strokeWidth = strokeW
        arcPaint.color = activeColor
        canvas.drawArc(arcRect, 160f, sweep, false, arcPaint)

        scorePaint.textSize = 23f * dp
        scorePaint.color = activeColor
        canvas.drawText(safetyScore.toString(), cx, cy - 3f * dp, scorePaint)

        denomPaint.textSize = 8.5f * dp
        denomPaint.color = theme.textTertiary
        canvas.drawText("SAFETY /100", cx, cy + 12f * dp, denomPaint)
    }
}
