package com.nullshield.dns.ui.widget

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.HeroStyle
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

class PowerShieldView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var theme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var ringColor: Int = theme.accent
    private var isProtected: Boolean = false
    private var animPhase: Float = 0f

    private var animator: ValueAnimator? = null

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val iconPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val arcRect = RectF()

    fun configure(spec: AppThemeSpec, activeColor: Int, active: Boolean) {
        theme = spec
        ringColor = activeColor
        isProtected = active
        if (active) startAnim() else stopAnim()
        invalidate()
    }

    private fun startAnim() {
        if (animator?.isRunning == true) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = if (theme.heroStyle == HeroStyle.CYBER_HUD) 4200L else 2200L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = if (theme.heroStyle == HeroStyle.CYBER_HUD) ValueAnimator.RESTART else ValueAnimator.REVERSE
            interpolator = LinearInterpolator()
            addUpdateListener {
                animPhase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    fun stopAnim() {
        animator?.cancel()
        animator = null
        animPhase = 0f
    }

    override fun onDetachedFromWindow() {
        stopAnim()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val cx = w / 2f
        val cy = h / 2f
        val maxR = min(w, h) / 2f - 4f
        val dp = resources.displayMetrics.density

        when (theme.heroStyle) {
            HeroStyle.CYBER_HUD -> drawCyberHud(canvas, cx, cy, maxR, dp)
            HeroStyle.SMOKED_GLASS -> drawSmokedGlass(canvas, cx, cy, maxR, dp)
            HeroStyle.CARBON_DIAL -> drawCarbonDial(canvas, cx, cy, maxR, dp)
            HeroStyle.TERMINAL_CONSOLE -> drawTerminalRing(canvas, cx, cy, maxR, dp)
            HeroStyle.DOT_MATRIX -> drawDotMatrix(canvas, cx, cy, maxR, dp)
            HeroStyle.BIOLUMINESCENT -> drawBioluminescent(canvas, cx, cy, maxR, dp)
            HeroStyle.TITANIUM_DISC -> drawTitaniumDisc(canvas, cx, cy, maxR, dp)
            HeroStyle.NORD_SOFT -> drawNordSoft(canvas, cx, cy, maxR, dp)
            HeroStyle.OLED_RING, HeroStyle.BENTO_COMPACT -> drawOledRing(canvas, cx, cy, maxR, dp)
        }

        drawPowerGlyph(canvas, cx, cy, maxR * 0.25f, dp)
    }

    private fun drawCyberHud(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        // Outer segmented radar arcs
        strokePaint.pathEffect = null
        strokePaint.shader = null
        strokePaint.strokeWidth = 2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(theme.accentSecondary, 110)
        arcRect.set(cx - r * 0.94f, cy - r * 0.94f, cx + r * 0.94f, cy + r * 0.94f)
        for (startDeg in intArrayOf(15, 105, 195, 285)) {
            c.drawArc(arcRect, startDeg.toFloat(), 60f, false, strokePaint)
        }

        // Radar tick marks
        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 120)
        for (i in 0 until 36) {
            val angle = Math.toRadians(i * 10.0)
            val inner = if (i % 3 == 0) r * 0.78f else r * 0.83f
            val outer = r * 0.89f
            c.drawLine(
                cx + (cos(angle) * inner).toFloat(),
                cy + (sin(angle) * inner).toFloat(),
                cx + (cos(angle) * outer).toFloat(),
                cy + (sin(angle) * outer).toFloat(),
                strokePaint
            )
        }

        // Rotating sweep glow when protected
        if (isProtected) {
            c.save()
            c.rotate(animPhase * 360f, cx, cy)
            fillPaint.shader = SweepGradient(
                cx, cy,
                intArrayOf(Color.TRANSPARENT, Color.TRANSPARENT, ColorUtils.setAlphaComponent(ringColor, 95)),
                floatArrayOf(0f, 0.78f, 1f)
            )
            c.drawCircle(cx, cy, r * 0.84f, fillPaint)
            fillPaint.shader = null
            c.restore()
        }

        // Core disc + glowing dual border
        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.58f, fillPaint)

        strokePaint.strokeWidth = 3f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.58f, strokePaint)

        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(theme.accentSecondary, 150)
        c.drawCircle(cx, cy, r * 0.67f, strokePaint)
    }

    private fun drawSmokedGlass(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val pulse = 0.82f + animPhase * 0.16f
        fillPaint.shader = RadialGradient(
            cx, cy, r * pulse,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 105 else 55),
                ColorUtils.setAlphaComponent(theme.accentSecondary, if (isProtected) 55 else 20),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.25f, 0.65f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r, fillPaint)
        fillPaint.shader = null

        fillPaint.color = ColorUtils.setAlphaComponent(theme.surface, 225)
        c.drawCircle(cx, cy, r * 0.68f, fillPaint)

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 2.5f * dp
        strokePaint.shader = LinearGradient(
            cx - r * 0.68f, cy - r * 0.68f, cx + r * 0.68f, cy + r * 0.68f,
            ringColor, theme.accentSecondary, Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 0.68f, strokePaint)
        strokePaint.shader = null
    }

    private fun drawCarbonDial(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        // Metallic outer bezel
        fillPaint.shader = LinearGradient(
            cx - r * 0.85f, cy - r * 0.85f, cx + r * 0.85f, cy + r * 0.85f,
            theme.outline, theme.surface, Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 0.84f, fillPaint)
        fillPaint.shader = null

        // Gauge ticks
        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 1.5f * dp
        for (i in 0 until 24) {
            val deg = -210 + i * 10
            val rad = Math.toRadians(deg.toDouble())
            val lit = isProtected && i <= (16 + (animPhase * 6).toInt())
            strokePaint.color = if (lit) ringColor else ColorUtils.setAlphaComponent(theme.textTertiary, 90)
            c.drawLine(
                cx + (cos(rad) * r * 0.88f).toFloat(),
                cy + (sin(rad) * r * 0.88f).toFloat(),
                cx + (cos(rad) * r * 0.96f).toFloat(),
                cy + (sin(rad) * r * 0.96f).toFloat(),
                strokePaint
            )
        }

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.72f, fillPaint)

        strokePaint.strokeWidth = 3f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.72f, strokePaint)
    }

    private fun drawTerminalRing(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.shader = null
        strokePaint.strokeWidth = 2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 140)
        strokePaint.pathEffect = DashPathEffect(floatArrayOf(6f * dp, 5f * dp), animPhase * 22f * dp)
        c.drawCircle(cx, cy, r * 0.86f, strokePaint)
        strokePaint.pathEffect = null

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.68f, fillPaint)

        strokePaint.strokeWidth = 2.5f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.68f, strokePaint)
    }

    private fun drawDotMatrix(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val count = 32
        for (i in 0 until count) {
            val rad = Math.toRadians(i * (360.0 / count))
            val alpha = if (isProtected) 220 else 85
            dotPaint.color = ColorUtils.setAlphaComponent(ringColor, alpha)
            val dx = cx + (cos(rad) * r * 0.86f).toFloat()
            val dy = cy + (sin(rad) * r * 0.86f).toFloat()
            c.drawCircle(dx, dy, 2.2f * dp, dotPaint)
        }

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.66f, fillPaint)

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 1.8f * dp
        strokePaint.color = theme.outline
        c.drawCircle(cx, cy, r * 0.66f, strokePaint)

        // Signature red/secondary dot indicator at top
        dotPaint.color = theme.accentSecondary
        c.drawCircle(cx, cy - r * 0.50f, 3.5f * dp, dotPaint)
    }

    private fun drawBioluminescent(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val glowScale = 0.86f + animPhase * 0.14f
        fillPaint.shader = RadialGradient(
            cx, cy, r * glowScale,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 130 else 50),
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 45 else 15),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.35f, 0.72f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r, fillPaint)
        fillPaint.shader = null

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.66f, fillPaint)

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 3f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.66f, strokePaint)
    }

    private fun drawTitaniumDisc(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        fillPaint.shader = LinearGradient(
            cx - r * 0.80f, cy - r * 0.80f, cx + r * 0.80f, cy + r * 0.80f,
            ColorUtils.blendARGB(theme.surfaceVariant, theme.textPrimary, 0.22f),
            theme.surface,
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 0.80f, fillPaint)
        fillPaint.shader = null

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 2.5f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.80f, strokePaint)

        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = theme.outline
        c.drawCircle(cx, cy, r * 0.68f, strokePaint)
    }

    private fun drawNordSoft(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val alpha = if (isProtected) (50 + (animPhase * 45).toInt()) else 30
        fillPaint.color = ColorUtils.setAlphaComponent(ringColor, alpha)
        c.drawCircle(cx, cy, r * 0.88f, fillPaint)

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.70f, fillPaint)

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 3.2f * dp
        strokePaint.shader = LinearGradient(
            cx - r, cy - r, cx + r, cy + r,
            ringColor, theme.accentSecondary, Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 0.70f, strokePaint)
        strokePaint.shader = null
    }

    private fun drawOledRing(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val pulseR = r * (0.82f + animPhase * 0.14f)
        fillPaint.color = ColorUtils.setAlphaComponent(ringColor, if (isProtected) 48 else 25)
        c.drawCircle(cx, cy, pulseR, fillPaint)

        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, r * 0.70f, fillPaint)

        strokePaint.pathEffect = null
        strokePaint.strokeWidth = 3.2f * dp
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, r * 0.70f, strokePaint)
    }

    private fun drawPowerGlyph(c: Canvas, cx: Float, cy: Float, glyphR: Float, dp: Float) {
        iconPaint.color = ringColor
        iconPaint.strokeWidth = 3.4f * dp
        arcRect.set(cx - glyphR, cy - glyphR, cx + glyphR, cy + glyphR)
        c.drawArc(arcRect, -55f, 290f, false, iconPaint)
        c.drawLine(cx, cy - glyphR * 1.12f, cx, cy - glyphR * 0.12f, iconPaint)
    }
}
