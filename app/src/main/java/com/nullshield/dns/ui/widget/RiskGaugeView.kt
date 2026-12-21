package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.SweepGradient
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

    private var score: Int = 0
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
        typeface = Typeface.MONOSPACE
    }
    private val arcRect = RectF()

    fun setRisk(riskScore: Int, spec: AppThemeSpec) {
        score = riskScore.coerceIn(0, 100)
        theme = spec
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val dp = resources.displayMetrics.density
        val defaultW = (118 * dp).toInt()
        val defaultH = (84 * dp).toInt()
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
        val strokeW = 10f * dp
        val pad = strokeW * 0.7f
        val diameter = minOf(w - pad * 2f, (h - pad) * 1.65f)
        val cx = w / 2f
        val cy = h * 0.76f
        val r = diameter / 2f
        arcRect.set(cx - r, cy - r, cx + r, cy + r)

        // Background track (220 deg horseshoe)
        trackPaint.strokeWidth = strokeW
        trackPaint.color = ColorUtils.setAlphaComponent(theme.outline, 130)
        canvas.drawArc(arcRect, 160f, 220f, false, trackPaint)

        val activeColor = when {
            score >= 70 -> theme.danger
            score >= 40 -> theme.warning
            score >= 20 -> ColorUtils.blendARGB(theme.accent, theme.warning, 0.55f)
            else -> theme.accent
        }

        val sweep = (220f * (score.coerceAtLeast(3) / 100f)).coerceAtMost(220f)
        arcPaint.strokeWidth = strokeW
        arcPaint.shader = SweepGradient(
            cx, cy,
            intArrayOf(theme.accent, theme.warning, theme.danger, activeColor),
            floatArrayOf(0f, 0.45f, 0.8f, 1f)
        )
        // Use solid activeColor for crisp readability at low scores, gradient at higher scores
        if (score < 35) {
            arcPaint.shader = null
            arcPaint.color = activeColor
        }
        canvas.drawArc(arcRect, 160f, sweep, false, arcPaint)

        scorePaint.textSize = (24f * dp)
        scorePaint.color = activeColor
        canvas.drawText(score.toString(), cx, cy - 2f * dp, scorePaint)

        denomPaint.textSize = (10f * dp)
        denomPaint.color = theme.textTertiary
        canvas.drawText("/100", cx, cy + 12f * dp, denomPaint)
    }
}
