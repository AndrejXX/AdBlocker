package com.nullshield.dns.ui.widget

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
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
import kotlin.math.PI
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
    private var buttonStyle: PowerButtonStyle = PowerButtonStyle.TITAN_CORE
    private var buttonSpeed: PowerButtonSpeed = PowerButtonSpeed.NORMAL
    private var buttonIcon: PowerButtonIcon = PowerButtonIcon.POWER
    private var animPhase: Float = 0f
    private var countdownFraction: Float = -1f
    private var countdownColor: Int = 0

    private var animator: ValueAnimator? = null

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val iconPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val arcRect = RectF()
    private val workPath = Path()

    fun configure(
        spec: AppThemeSpec,
        activeColor: Int,
        active: Boolean,
        styleId: String = buttonStyle.id,
        speedId: String = buttonSpeed.id,
        iconId: String = buttonIcon.id
    ) {
        theme = spec
        ringColor = activeColor
        isProtected = active
        buttonStyle = PowerButtonStyle.byId(styleId)
        val nextSpeed = PowerButtonSpeed.byId(speedId)
        val speedChanged = nextSpeed != buttonSpeed
        buttonSpeed = nextSpeed
        buttonIcon = PowerButtonIcon.byId(iconId)
        if (active) {
            if (speedChanged) {
                stopAnim()
            }
            startAnim()
        } else {
            stopAnim()
        }
        invalidate()
    }

    private fun startAnim() {
        if (!isAttachedToWindow || windowVisibility != View.VISIBLE || !isShown) return
        if (animator?.isRunning == true) {
            if (animator?.isPaused == true) animator?.resume()
            return
        }
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = buttonSpeed.durationMs
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.RESTART
            interpolator = LinearInterpolator()
            addUpdateListener {
                animPhase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    fun setCountdownProgress(fraction: Float?, color: Int? = null) {
        val nextFrac = fraction?.coerceIn(0f, 1f) ?: -1f
        val nextColor = color ?: ringColor
        if (nextFrac != countdownFraction || nextColor != countdownColor) {
            countdownFraction = nextFrac
            countdownColor = nextColor
            invalidate()
        }
    }

    fun stopAnim() {
        animator?.cancel()
        animator = null
        animPhase = 0f
    }

    private fun syncAnimVisibility() {
        val visible = isAttachedToWindow && windowVisibility == View.VISIBLE && isShown
        val anim = animator
        if (!isProtected) {
            stopAnim()
            return
        }
        if (visible) {
            if (anim == null) {
                startAnim()
            } else if (anim.isPaused) {
                anim.resume()
            }
        } else {
            if (anim != null && anim.isRunning && !anim.isPaused) {
                anim.pause()
            }
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        syncAnimVisibility()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        syncAnimVisibility()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        syncAnimVisibility()
    }

    override fun onDetachedFromWindow() {
        stopAnim()
        super.onDetachedFromWindow()
    }

    private fun wave01(cycles: Float = 1f, offset: Float = 0f): Float {
        return (sin(((animPhase * cycles + offset) * 2.0 * PI)).toFloat() * 0.5f + 0.5f)
    }

    private fun monoShadeDark(): Int = ColorUtils.blendARGB(ringColor, Color.BLACK, if (theme.isLight) 0.18f else 0.36f)
    private fun monoShadeSoft(): Int = ColorUtils.blendARGB(ringColor, Color.BLACK, if (theme.isLight) 0.10f else 0.20f)
    private fun monoShadeBright(): Int = ColorUtils.blendARGB(ringColor, Color.WHITE, if (theme.isLight) 0.08f else 0.22f)

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val cx = w / 2f
        val cy = h / 2f
        val maxR = min(w, h) / 2f - 4f
        if (maxR <= 0f) return
        val dp = resources.displayMetrics.density
        val scale = (maxR / (72f * dp)).coerceIn(0.40f, 1.58f)

        // Reset shared paint states
        strokePaint.pathEffect = null
        strokePaint.shader = null
        strokePaint.strokeCap = Paint.Cap.BUTT
        fillPaint.shader = null

        when (buttonStyle) {
            PowerButtonStyle.TITAN_CORE -> drawTitanCore(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.CYBER_RADAR -> drawCyberRadar(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.PLASMA_PULSE -> drawPlasmaPulse(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.ORBITAL_SATELLITES -> drawOrbitalSatellites(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.HEX_REACTOR -> drawHexReactor(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.SONIC_EQUALIZER -> drawSonicEqualizer(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.QUANTUM_ATOM -> drawQuantumAtom(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.MATRIX_DOTS -> drawMatrixDots(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.VORTEX_SPIRAL -> drawVortexSpiral(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.GYRO_GIMBAL -> drawGyroGimbal(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.SONAR_PING -> drawSonarPing(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.NEON_COMET -> drawNeonComet(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.CARBON_TACHOMETER -> drawCarbonTachometer(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.BIOLUMINESCENT -> drawBioluminescent(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.CIRCUIT_PCB -> drawCircuitPcb(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.PRISM_AURORA -> drawPrismAurora(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.SHIELD_BASTION -> drawShieldBastion(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.HARMONIC_WAVE -> drawHarmonicWave(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.CHRONO_GEAR -> drawChronoGear(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.TERMINAL_DASH -> drawTerminalDash(canvas, cx, cy, maxR, dp * scale)
            PowerButtonStyle.STARBURST_NOVA -> drawStarburstNova(canvas, cx, cy, maxR, dp * scale)
        }

        if (countdownFraction in 0f..1f) {
            val arcR = maxR * 0.93f
            arcRect.set(cx - arcR, cy - arcR, cx + arcR, cy + arcR)
            strokePaint.pathEffect = null
            strokePaint.shader = null
            strokePaint.strokeCap = Paint.Cap.ROUND
            strokePaint.strokeWidth = 4.2f * dp * scale
            strokePaint.color = ColorUtils.setAlphaComponent(countdownColor, 50)
            canvas.drawCircle(cx, cy, arcR, strokePaint)
            strokePaint.color = countdownColor
            canvas.drawArc(arcRect, -90f, 360f * countdownFraction, false, strokePaint)
        }

        drawPowerGlyph(canvas, cx, cy, maxR * 0.255f, dp * scale)
    }

    private fun drawCoreDisc(c: Canvas, cx: Float, cy: Float, coreR: Float, borderDp: Float) {
        fillPaint.shader = null
        fillPaint.color = theme.surface
        c.drawCircle(cx, cy, coreR, fillPaint)

        fillPaint.shader = RadialGradient(
            cx, cy, coreR,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 58 else 22),
                ColorUtils.setAlphaComponent(monoShadeDark(), if (isProtected) 28 else 8),
                Color.TRANSPARENT
            ),
            floatArrayOf(0f, 0.65f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, coreR, fillPaint)
        fillPaint.shader = null

        strokePaint.pathEffect = null
        strokePaint.shader = null
        strokePaint.strokeWidth = borderDp * 1.25f
        strokePaint.color = ringColor
        c.drawCircle(cx, cy, coreR, strokePaint)
    }

    // 1. Titan Core Armor (Ultra-massive monochromatic armored shield)
    private fun drawTitanCore(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val breath = 0.96f + wave01(1f) * 0.04f

        fillPaint.shader = RadialGradient(
            cx, cy, r * 1.02f,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 80 else 28),
                ColorUtils.setAlphaComponent(monoShadeDark(), if (isProtected) 48 else 14),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.28f, 0.72f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 1.02f, fillPaint)
        fillPaint.shader = null

        strokePaint.strokeWidth = 1.4f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 135)
        c.drawCircle(cx, cy, r * 0.97f, strokePaint)

        val rotOuter = if (isProtected) animPhase * 360f else 0f
        c.save()
        c.rotate(rotOuter * 0.5f, cx, cy)
        strokePaint.strokeCap = Paint.Cap.BUTT
        strokePaint.strokeWidth = 5.4f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 220)
        arcRect.set(cx - r * 0.91f, cy - r * 0.91f, cx + r * 0.91f, cy + r * 0.91f)
        for (startDeg in intArrayOf(-30, 60, 150, 240)) {
            c.drawArc(arcRect, startDeg.toFloat(), 58f, false, strokePaint)
        }
        strokePaint.strokeWidth = 2.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeDark(), 195)
        for (startDeg in intArrayOf(34, 124, 214, 304)) {
            c.drawArc(arcRect, startDeg.toFloat(), 20f, false, strokePaint)
        }
        c.restore()

        for (i in 0 until 60) {
            val angle = Math.toRadians(i * 6.0)
            val isMajor = (i % 5 == 0)
            val inner = if (isMajor) r * 0.755f else r * 0.79f
            val outer = r * 0.845f
            strokePaint.strokeWidth = if (isMajor) 1.9f * dp else 1.0f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(
                if (isMajor) monoShadeBright() else monoShadeSoft(),
                if (isMajor) 205 else 120
            )
            c.drawLine(
                cx + (cos(angle) * inner).toFloat(),
                cy + (sin(angle) * inner).toFloat(),
                cx + (cos(angle) * outer).toFloat(),
                cy + (sin(angle) * outer).toFloat(),
                strokePaint
            )
        }

        c.save()
        c.rotate(-rotOuter, cx, cy)
        strokePaint.strokeWidth = 3.8f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 215)
        arcRect.set(cx - r * 0.695f, cy - r * 0.695f, cx + r * 0.695f, cy + r * 0.695f)
        for (startDeg in intArrayOf(0, 120, 240)) {
            c.drawArc(arcRect, startDeg.toFloat(), 84f, false, strokePaint)
        }
        c.restore()

        if (isProtected) {
            c.save()
            c.rotate(rotOuter, cx, cy)
            fillPaint.shader = SweepGradient(
                cx, cy,
                intArrayOf(
                    Color.TRANSPARENT,
                    Color.TRANSPARENT,
                    ColorUtils.setAlphaComponent(ringColor, 115)
                ),
                floatArrayOf(0f, 0.74f, 1f)
            )
            c.drawCircle(cx, cy, r * 0.84f, fillPaint)
            fillPaint.shader = null
            c.restore()
        }

        drawCoreDisc(c, cx, cy, r * 0.56f * breath, 3.8f * dp)
        strokePaint.strokeWidth = 1.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeBright(), 150)
        c.drawCircle(cx, cy, r * 0.62f * breath, strokePaint)
    }

    // 1. Cyber Radar HUD
    private fun drawCyberRadar(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.strokeWidth = 2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 120)
        arcRect.set(cx - r * 0.94f, cy - r * 0.94f, cx + r * 0.94f, cy + r * 0.94f)
        for (startDeg in intArrayOf(15, 105, 195, 285)) {
            c.drawArc(arcRect, startDeg.toFloat(), 60f, false, strokePaint)
        }

        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 125)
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

        if (isProtected) {
            c.save()
            c.rotate(animPhase * 360f, cx, cy)
            fillPaint.shader = SweepGradient(
                cx, cy,
                intArrayOf(Color.TRANSPARENT, Color.TRANSPARENT, ColorUtils.setAlphaComponent(ringColor, 100)),
                floatArrayOf(0f, 0.76f, 1f)
            )
            c.drawCircle(cx, cy, r * 0.84f, fillPaint)
            fillPaint.shader = null
            c.restore()
        }

        drawCoreDisc(c, cx, cy, r * 0.58f, 3f * dp)
        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 150)
        c.drawCircle(cx, cy, r * 0.67f, strokePaint)
    }

    // 2. Plasma Pulse
    private fun drawPlasmaPulse(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val glow = 0.76f + wave01(2f) * 0.16f
        fillPaint.shader = RadialGradient(
            cx, cy, r * glow,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 125 else 45),
                ColorUtils.setAlphaComponent(monoShadeSoft(), if (isProtected) 55 else 15),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.3f, 0.68f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r, fillPaint)
        fillPaint.shader = null

        if (isProtected) {
            for (k in 0 until 3) {
                val p = (animPhase + k / 3f) % 1f
                val waveR = r * (0.58f + p * 0.40f)
                val alpha = ((1f - p) * 190f).toInt().coerceIn(0, 255)
                strokePaint.strokeWidth = (2.4f - p * 1.4f) * dp
                strokePaint.color = ColorUtils.setAlphaComponent(ringColor, alpha)
                c.drawCircle(cx, cy, waveR, strokePaint)
            }
        } else {
            strokePaint.strokeWidth = 1.5f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 80)
            c.drawCircle(cx, cy, r * 0.82f, strokePaint)
        }

        drawCoreDisc(c, cx, cy, r * 0.58f, 3.2f * dp)
    }

    // 3. Orbital Satellites
    private fun drawOrbitalSatellites(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(theme.outline, 160)
        c.drawCircle(cx, cy, r * 0.90f, strokePaint)
        c.drawCircle(cx, cy, r * 0.74f, strokePaint)

        val degOuter = if (isProtected) animPhase * 360f else 30f
        val degInner = if (isProtected) -animPhase * 720f else 210f

        // Outer trail + 2 satellites
        strokePaint.strokeCap = Paint.Cap.ROUND
        strokePaint.strokeWidth = 2.4f * dp
        arcRect.set(cx - r * 0.90f, cy - r * 0.90f, cx + r * 0.90f, cy + r * 0.90f)
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 150)
        c.drawArc(arcRect, degOuter - 50f, 50f, false, strokePaint)
        c.drawArc(arcRect, degOuter + 130f, 50f, false, strokePaint)

        for (offset in floatArrayOf(0f, 180f)) {
            val rad = Math.toRadians((degOuter + offset).toDouble())
            val sx = cx + (cos(rad) * r * 0.90f).toFloat()
            val sy = cy + (sin(rad) * r * 0.90f).toFloat()
            dotPaint.color = ringColor
            c.drawCircle(sx, sy, 4.2f * dp, dotPaint)
            dotPaint.color = ColorUtils.setAlphaComponent(ringColor, 70)
            c.drawCircle(sx, sy, 7.5f * dp, dotPaint)
        }

        // Inner satellite
        val radIn = Math.toRadians(degInner.toDouble())
        val ix = cx + (cos(radIn) * r * 0.74f).toFloat()
        val iy = cy + (sin(radIn) * r * 0.74f).toFloat()
        arcRect.set(cx - r * 0.74f, cy - r * 0.74f, cx + r * 0.74f, cy + r * 0.74f)
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 160)
        c.drawArc(arcRect, degInner, 45f, false, strokePaint)
        dotPaint.color = monoShadeSoft()
        c.drawCircle(ix, iy, 3.6f * dp, dotPaint)

        drawCoreDisc(c, cx, cy, r * 0.57f, 2.8f * dp)
    }

    // 4. Hex Reactor
    private fun drawHexReactor(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val rotOuter = if (isProtected) animPhase * 360f else 0f
        val rotInner = if (isProtected) -animPhase * 360f else 30f
        val pulse = if (isProtected) (0.94f + wave01(2f) * 0.06f) else 0.95f

        drawPolygonPath(cx, cy, r * 0.92f * pulse, 6, rotOuter)
        strokePaint.strokeWidth = 2.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 175)
        c.drawPath(workPath, strokePaint)

        // Pulsing vertices on outer hex
        dotPaint.color = ringColor
        for (i in 0 until 6) {
            val rad = Math.toRadians(rotOuter + i * 60.0)
            c.drawCircle(
                cx + (cos(rad) * r * 0.92f * pulse).toFloat(),
                cy + (sin(rad) * r * 0.92f * pulse).toFloat(),
                3.2f * dp,
                dotPaint
            )
        }

        drawPolygonPath(cx, cy, r * 0.77f, 6, rotInner)
        strokePaint.strokeWidth = 1.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 145)
        c.drawPath(workPath, strokePaint)

        drawCoreDisc(c, cx, cy, r * 0.56f, 3f * dp)
    }

    // 5. Sonic Equalizer
    private fun drawSonicEqualizer(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val bars = 32
        strokePaint.strokeCap = Paint.Cap.ROUND
        strokePaint.strokeWidth = 2.6f * dp
        for (i in 0 until bars) {
            val angle = Math.toRadians(i * (360.0 / bars))
            val hFactor = if (isProtected) {
                val w1 = sin(animPhase * 2.0 * PI * 2.0 + i * 0.55).toFloat()
                val w2 = cos(animPhase * 2.0 * PI - i * 0.35).toFloat()
                0.35f + ((w1 * 0.5f + w2 * 0.5f) * 0.5f + 0.5f) * 0.65f
            } else {
                0.28f
            }
            val inner = r * 0.68f
            val outer = r * (0.72f + 0.24f * hFactor)
            strokePaint.color = if (i % 4 == 0) monoShadeSoft() else ColorUtils.setAlphaComponent(ringColor, (130 + hFactor * 125).toInt().coerceIn(80, 255))
            c.drawLine(
                cx + (cos(angle) * inner).toFloat(),
                cy + (sin(angle) * inner).toFloat(),
                cx + (cos(angle) * outer).toFloat(),
                cy + (sin(angle) * outer).toFloat(),
                strokePaint
            )
        }
        drawCoreDisc(c, cx, cy, r * 0.58f, 2.8f * dp)
    }

    // 6. Quantum Atom
    private fun drawQuantumAtom(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val rx = r * 0.94f
        val ry = r * 0.44f
        for (orbit in 0 until 3) {
            val tilt = orbit * 60f + (if (isProtected) animPhase * 360f else 0f)
            c.save()
            c.rotate(tilt, cx, cy)
            arcRect.set(cx - rx, cy - ry, cx + rx, cy + ry)
            strokePaint.strokeWidth = 1.6f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(
                if (orbit == 1) monoShadeSoft() else ringColor,
                145
            )
            c.drawOval(arcRect, strokePaint)

            val eAngle = ((if (isProtected) animPhase * 2f else 0.15f) + orbit * 0.33f) * 2.0 * PI
            val ex = cx + (cos(eAngle) * rx).toFloat()
            val ey = cy + (sin(eAngle) * ry).toFloat()
            dotPaint.color = if (orbit == 1) monoShadeSoft() else ringColor
            c.drawCircle(ex, ey, 3.8f * dp, dotPaint)
            c.restore()
        }
        drawCoreDisc(c, cx, cy, r * 0.54f, 3f * dp)
    }

    // 7. Dot Matrix Wave
    private fun drawMatrixDots(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val outerCount = 36
        val innerCount = 24
        for (i in 0 until outerCount) {
            val frac = i.toFloat() / outerCount
            val rad = frac * 2.0 * PI
            val wave = if (isProtected) (sin((frac - animPhase) * 2.0 * PI).toFloat() * 0.5f + 0.5f) else 0.3f
            val dotR = (1.6f + wave * 2.2f) * dp
            dotPaint.color = ColorUtils.setAlphaComponent(ringColor, (70 + wave * 185).toInt())
            c.drawCircle(
                cx + (cos(rad) * r * 0.90f).toFloat(),
                cy + (sin(rad) * r * 0.90f).toFloat(),
                dotR,
                dotPaint
            )
        }
        for (i in 0 until innerCount) {
            val frac = i.toFloat() / innerCount
            val rad = frac * 2.0 * PI
            val wave = if (isProtected) (sin((frac + animPhase) * 2.0 * PI).toFloat() * 0.5f + 0.5f) else 0.25f
            val dotR = (1.3f + wave * 1.6f) * dp
            dotPaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), (60 + wave * 175).toInt())
            c.drawCircle(
                cx + (cos(rad) * r * 0.74f).toFloat(),
                cy + (sin(rad) * r * 0.74f).toFloat(),
                dotR,
                dotPaint
            )
        }
        drawCoreDisc(c, cx, cy, r * 0.58f, 2.5f * dp)
    }

    // 8. Vortex Spiral
    private fun drawVortexSpiral(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val rot = if (isProtected) animPhase * 360f else 0f
        strokePaint.strokeCap = Paint.Cap.ROUND
        val arms = 6
        c.save()
        c.rotate(rot, cx, cy)
        for (a in 0 until arms) {
            workPath.reset()
            val baseAngle = a * (2.0 * PI / arms)
            val steps = 16
            for (s in 0..steps) {
                val t = s.toFloat() / steps
                val rad = baseAngle + t * 1.15
                val dist = r * (0.62f + t * 0.34f)
                val px = cx + (cos(rad) * dist).toFloat()
                val py = cy + (sin(rad) * dist).toFloat()
                if (s == 0) workPath.moveTo(px, py) else workPath.lineTo(px, py)
            }
            strokePaint.strokeWidth = 2.4f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(
                if (a % 2 == 0) ringColor else monoShadeSoft(),
                if (isProtected) 185 else 95
            )
            c.drawPath(workPath, strokePaint)
        }
        c.restore()
        drawCoreDisc(c, cx, cy, r * 0.57f, 3f * dp)
    }

    // 9. Gyroscope Gimbal
    private fun drawGyroGimbal(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.strokeCap = Paint.Cap.ROUND
        val r1 = r * 0.94f
        val r2 = r * 0.82f
        val r3 = r * 0.70f

        val d1 = if (isProtected) animPhase * 360f else 0f
        val d2 = if (isProtected) -animPhase * 360f else 45f
        val d3 = if (isProtected) animPhase * 720f else 90f

        strokePaint.strokeWidth = 2.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 200)
        arcRect.set(cx - r1, cy - r1, cx + r1, cy + r1)
        c.drawArc(arcRect, d1, 110f, false, strokePaint)
        c.drawArc(arcRect, d1 + 180f, 110f, false, strokePaint)

        strokePaint.strokeWidth = 2.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 185)
        arcRect.set(cx - r2, cy - r2, cx + r2, cy + r2)
        c.drawArc(arcRect, d2, 95f, false, strokePaint)
        c.drawArc(arcRect, d2 + 120f, 95f, false, strokePaint)
        c.drawArc(arcRect, d2 + 240f, 95f, false, strokePaint)

        strokePaint.strokeWidth = 1.8f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 145)
        arcRect.set(cx - r3, cy - r3, cx + r3, cy + r3)
        c.drawArc(arcRect, d3, 140f, false, strokePaint)
        c.drawArc(arcRect, d3 + 180f, 140f, false, strokePaint)

        drawCoreDisc(c, cx, cy, r * 0.56f, 2.8f * dp)
    }

    // 10. Deep Sonar Ping
    private fun drawSonarPing(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        // Crosshairs & range circles
        strokePaint.strokeWidth = 1f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 70)
        c.drawCircle(cx, cy, r * 0.94f, strokePaint)
        c.drawCircle(cx, cy, r * 0.76f, strokePaint)
        c.drawLine(cx - r * 0.96f, cy, cx + r * 0.96f, cy, strokePaint)
        c.drawLine(cx, cy - r * 0.96f, cx, cy + r * 0.96f, strokePaint)

        if (isProtected) {
            // Rotating sonar sweep
            c.save()
            c.rotate(animPhase * 360f, cx, cy)
            fillPaint.shader = SweepGradient(
                cx, cy,
                intArrayOf(Color.TRANSPARENT, Color.TRANSPARENT, ColorUtils.setAlphaComponent(ringColor, 115)),
                floatArrayOf(0f, 0.80f, 1f)
            )
            c.drawCircle(cx, cy, r * 0.94f, fillPaint)
            fillPaint.shader = null
            strokePaint.strokeWidth = 1.8f * dp
            strokePaint.color = ringColor
            c.drawLine(cx, cy, cx + r * 0.94f, cy, strokePaint)
            c.restore()

            // Expanding ping ring
            val pingR = r * (0.58f + animPhase * 0.36f)
            strokePaint.strokeWidth = 1.8f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), ((1f - animPhase) * 200).toInt())
            c.drawCircle(cx, cy, pingR, strokePaint)

            // Echo blips
            val blipAlpha = (wave01(2f) * 220).toInt()
            dotPaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), blipAlpha)
            c.drawCircle(cx + r * 0.58f, cy - r * 0.48f, 3.2f * dp, dotPaint)
            c.drawCircle(cx - r * 0.62f, cy + r * 0.42f, 2.8f * dp, dotPaint)
        }

        drawCoreDisc(c, cx, cy, r * 0.56f, 2.8f * dp)
    }

    // 11. Twin Neon Comets
    private fun drawNeonComet(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(theme.outline, 110)
        c.drawCircle(cx, cy, r * 0.88f, strokePaint)
        c.drawCircle(cx, cy, r * 0.74f, strokePaint)

        val deg1 = if (isProtected) animPhase * 360f else 0f
        val deg2 = if (isProtected) -animPhase * 360f else 180f

        c.save()
        c.rotate(deg1, cx, cy)
        strokePaint.strokeCap = Paint.Cap.ROUND
        strokePaint.strokeWidth = 4.2f * dp
        strokePaint.shader = SweepGradient(
            cx, cy,
            intArrayOf(Color.TRANSPARENT, ColorUtils.setAlphaComponent(ringColor, 60), ringColor),
            floatArrayOf(0f, 0.55f, 1f)
        )
        c.drawCircle(cx, cy, r * 0.88f, strokePaint)
        strokePaint.shader = null
        c.restore()

        c.save()
        c.rotate(deg2, cx, cy)
        strokePaint.strokeWidth = 3.2f * dp
        strokePaint.shader = SweepGradient(
            cx, cy,
            intArrayOf(Color.TRANSPARENT, ColorUtils.setAlphaComponent(monoShadeSoft(), 60), monoShadeSoft()),
            floatArrayOf(0f, 0.60f, 1f)
        )
        c.drawCircle(cx, cy, r * 0.74f, strokePaint)
        strokePaint.shader = null
        c.restore()

        drawCoreDisc(c, cx, cy, r * 0.57f, 2.8f * dp)
    }

    // 12. Carbon Tachometer
    private fun drawCarbonTachometer(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        fillPaint.shader = LinearGradient(
            cx - r * 0.84f, cy - r * 0.84f, cx + r * 0.84f, cy + r * 0.84f,
            theme.outline, theme.surface, Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r * 0.82f, fillPaint)
        fillPaint.shader = null

        val totalTicks = 28
        val litCount = if (isProtected) (14 + (wave01(2f) * 14f).toInt()) else 0
        strokePaint.strokeCap = Paint.Cap.ROUND
        strokePaint.strokeWidth = 2.2f * dp
        for (i in 0 until totalTicks) {
            val deg = -225f + i * (270f / (totalTicks - 1))
            val rad = Math.toRadians(deg.toDouble())
            val isLit = i < litCount
            strokePaint.color = when {
                isLit && i >= totalTicks - 5 -> monoShadeBright()
                isLit -> ringColor
                else -> ColorUtils.setAlphaComponent(theme.textTertiary, 85)
            }
            val inner = if (i % 4 == 0) r * 0.84f else r * 0.88f
            c.drawLine(
                cx + (cos(rad) * inner).toFloat(),
                cy + (sin(rad) * inner).toFloat(),
                cx + (cos(rad) * r * 0.96f).toFloat(),
                cy + (sin(rad) * r * 0.96f).toFloat(),
                strokePaint
            )
        }

        drawCoreDisc(c, cx, cy, r * 0.66f, 3.2f * dp)
    }

    // 13. Bioluminescent Halo
    private fun drawBioluminescent(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val breath = wave01(1f)
        val glowScale = 0.82f + breath * 0.18f
        fillPaint.shader = RadialGradient(
            cx, cy, r * glowScale,
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 150 else 50),
                ColorUtils.setAlphaComponent(monoShadeSoft(), if (isProtected) 70 else 18),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.32f, 0.70f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r, fillPaint)
        fillPaint.shader = null

        // Floating bio-spores
        for (i in 0 until 10) {
            val baseAngle = i * (2.0 * PI / 10.0) + (if (isProtected) animPhase * 2.0 * PI * 0.5 else 0.0)
            val bob = wave01(2f, i * 0.13f)
            val dist = r * (0.72f + bob * 0.22f)
            val sx = cx + (cos(baseAngle) * dist).toFloat()
            val sy = cy + (sin(baseAngle) * dist).toFloat()
            dotPaint.color = ColorUtils.setAlphaComponent(
                if (i % 2 == 0) ringColor else monoShadeSoft(),
                if (isProtected) (110 + bob * 130).toInt() else 75
            )
            c.drawCircle(sx, sy, (2.2f + bob * 2f) * dp, dotPaint)
        }

        drawCoreDisc(c, cx, cy, r * 0.60f, 3f * dp)
    }

    // 14. Circuit Trace
    private fun drawCircuitPcb(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        strokePaint.strokeCap = Paint.Cap.ROUND
        val traces = 8
        for (i in 0 until traces) {
            val angle = Math.toRadians(i * 45.0)
            val cosA = cos(angle).toFloat()
            val sinA = sin(angle).toFloat()
            val x1 = cx + cosA * r * 0.62f
            val y1 = cy + sinA * r * 0.62f
            val x2 = cx + cosA * r * 0.89f
            val y2 = cy + sinA * r * 0.89f

            strokePaint.strokeWidth = 1.8f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 125)
            c.drawLine(x1, y1, x2, y2, strokePaint)

            // Terminal pad
            strokePaint.strokeWidth = 1.6f * dp
            strokePaint.color = ringColor
            c.drawCircle(x2, y2, 3.6f * dp, strokePaint)

            // Animated data pulse moving along trace
            if (isProtected) {
                val p = (animPhase * 2f + i * 0.125f) % 1f
                val dist = r * (0.62f + p * 0.27f)
                dotPaint.color = if (i % 2 == 0) ringColor else monoShadeSoft()
                c.drawCircle(cx + cosA * dist, cy + sinA * dist, 3.2f * dp, dotPaint)
            }
        }

        strokePaint.strokeWidth = 1.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 110)
        c.drawCircle(cx, cy, r * 0.76f, strokePaint)

        drawCoreDisc(c, cx, cy, r * 0.58f, 3f * dp)
    }

    // 15. Prism Aurora
    private fun drawPrismAurora(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val rot = if (isProtected) animPhase * 360f else 0f
        c.save()
        c.rotate(rot, cx, cy)
        val c1 = ringColor
        val c2 = monoShadeSoft()
        val c3 = monoShadeBright()
        fillPaint.shader = SweepGradient(
            cx, cy,
            intArrayOf(
                ColorUtils.setAlphaComponent(c1, 120),
                ColorUtils.setAlphaComponent(c2, 120),
                ColorUtils.setAlphaComponent(c3, 120),
                ColorUtils.setAlphaComponent(c1, 120)
            ),
            null
        )
        c.drawCircle(cx, cy, r * 0.92f, fillPaint)
        fillPaint.shader = null
        c.restore()

        // Smoked glass core + rotating prismatic rim
        fillPaint.color = ColorUtils.setAlphaComponent(theme.surface, 232)
        c.drawCircle(cx, cy, r * 0.68f, fillPaint)

        c.save()
        c.rotate(-rot, cx, cy)
        strokePaint.strokeWidth = 3.5f * dp
        strokePaint.shader = SweepGradient(cx, cy, intArrayOf(c1, c2, c3, c1), null)
        c.drawCircle(cx, cy, r * 0.68f, strokePaint)
        strokePaint.shader = null
        c.restore()
    }

    // 16. Fortress Bastion
    private fun drawShieldBastion(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val expand = if (isProtected) (0.92f + wave01(2f) * 0.06f) else 0.93f
        drawPolygonPath(cx, cy, r * expand, 8, 22.5f)
        strokePaint.strokeWidth = 2.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 185)
        c.drawPath(workPath, strokePaint)

        // 4 Locking chevrons at cardinal points
        val lockOffset = if (isProtected) (wave01(2f) * r * 0.05f) else 0f
        strokePaint.strokeWidth = 2.4f * dp
        strokePaint.strokeCap = Paint.Cap.ROUND
        strokePaint.color = monoShadeSoft()
        for (i in 0 until 4) {
            c.save()
            c.rotate(i * 90f, cx, cy)
            val tipY = cy - r * 0.72f - lockOffset
            c.drawLine(cx - 7f * dp, tipY - 6f * dp, cx, tipY, strokePaint)
            c.drawLine(cx + 7f * dp, tipY - 6f * dp, cx, tipY, strokePaint)
            c.restore()
        }

        drawPolygonPath(cx, cy, r * 0.62f, 8, 22.5f)
        fillPaint.color = theme.surface
        c.drawPath(workPath, fillPaint)
        strokePaint.strokeWidth = 3f * dp
        strokePaint.color = ringColor
        c.drawPath(workPath, strokePaint)
    }

    // 17. Harmonic Wave
    private fun drawHarmonicWave(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val points = 96
        for (layer in 0 until 2) {
            workPath.reset()
            val lobes = if (layer == 0) 6.0 else 8.0
            val phaseShift = if (isProtected) animPhase * 2.0 * PI * (if (layer == 0) 2.0 else -2.0) else 0.0
            val baseR = if (layer == 0) r * 0.84f else r * 0.76f
            val amp = if (layer == 0) r * 0.08f else r * 0.055f

            for (i in 0..points) {
                val theta = (i.toDouble() / points) * 2.0 * PI
                val modR = baseR + (sin(theta * lobes + phaseShift) * amp).toFloat()
                val px = cx + (cos(theta) * modR).toFloat()
                val py = cy + (sin(theta) * modR).toFloat()
                if (i == 0) workPath.moveTo(px, py) else workPath.lineTo(px, py)
            }
            workPath.close()
            strokePaint.strokeWidth = if (layer == 0) 2.4f * dp else 1.6f * dp
            strokePaint.color = ColorUtils.setAlphaComponent(
                if (layer == 0) ringColor else monoShadeSoft(),
                if (layer == 0) 210 else 155
            )
            c.drawPath(workPath, strokePaint)
        }

        drawCoreDisc(c, cx, cy, r * 0.58f, 2.8f * dp)
    }

    // 18. Chrono Gear
    private fun drawChronoGear(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val teeth = 20
        val rot = if (isProtected) animPhase * 360f else 0f
        c.save()
        c.rotate(rot, cx, cy)
        workPath.reset()
        val rInner = r * 0.82f
        val rOuter = r * 0.94f
        val step = (2.0 * PI) / teeth
        for (i in 0 until teeth) {
            val a0 = i * step
            val a1 = a0 + step * 0.22
            val a2 = a0 + step * 0.50
            val a3 = a0 + step * 0.72
            val p0x = cx + (cos(a0) * rInner).toFloat()
            val p0y = cy + (sin(a0) * rInner).toFloat()
            if (i == 0) workPath.moveTo(p0x, p0y) else workPath.lineTo(p0x, p0y)
            workPath.lineTo(cx + (cos(a1) * rOuter).toFloat(), cy + (sin(a1) * rOuter).toFloat())
            workPath.lineTo(cx + (cos(a2) * rOuter).toFloat(), cy + (sin(a2) * rOuter).toFloat())
            workPath.lineTo(cx + (cos(a3) * rInner).toFloat(), cy + (sin(a3) * rInner).toFloat())
        }
        workPath.close()
        strokePaint.strokeWidth = 2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 180)
        c.drawPath(workPath, strokePaint)
        c.restore()

        // Counter-rotating inner escapement ticks
        c.save()
        c.rotate(-rot * 2f, cx, cy)
        strokePaint.strokeWidth = 1.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 165)
        for (i in 0 until 12) {
            val rad = Math.toRadians(i * 30.0)
            c.drawLine(
                cx + (cos(rad) * r * 0.67f).toFloat(),
                cy + (sin(rad) * r * 0.67f).toFloat(),
                cx + (cos(rad) * r * 0.75f).toFloat(),
                cy + (sin(rad) * r * 0.75f).toFloat(),
                strokePaint
            )
        }
        c.restore()

        drawCoreDisc(c, cx, cy, r * 0.58f, 3f * dp)
    }

    // 19. Terminal Dash
    private fun drawTerminalDash(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val dashLen = 8f * dp
        val gapLen = 6f * dp
        val period = dashLen + gapLen

        strokePaint.strokeWidth = 2.2f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(ringColor, 175)
        strokePaint.pathEffect = DashPathEffect(floatArrayOf(dashLen, gapLen), if (isProtected) animPhase * period * 4f else 0f)
        c.drawCircle(cx, cy, r * 0.90f, strokePaint)

        strokePaint.strokeWidth = 1.6f * dp
        strokePaint.color = ColorUtils.setAlphaComponent(monoShadeSoft(), 155)
        strokePaint.pathEffect = DashPathEffect(floatArrayOf(4f * dp, 6f * dp), if (isProtected) -animPhase * 10f * dp * 4f else 0f)
        c.drawCircle(cx, cy, r * 0.76f, strokePaint)
        strokePaint.pathEffect = null

        // Console corner brackets [ ]
        strokePaint.strokeWidth = 2.4f * dp
        strokePaint.color = ringColor
        val br = r * 0.96f
        arcRect.set(cx - br, cy - br, cx + br, cy + br)
        c.drawArc(arcRect, -25f, 50f, false, strokePaint)
        c.drawArc(arcRect, 155f, 50f, false, strokePaint)

        drawCoreDisc(c, cx, cy, r * 0.60f, 2.8f * dp)
    }

    // 20. Starburst Nova
    private fun drawStarburstNova(c: Canvas, cx: Float, cy: Float, r: Float, dp: Float) {
        val rays = 16
        val rot = if (isProtected) animPhase * 360f else 0f
        val pulse = if (isProtected) wave01(2f) else 0.3f

        fillPaint.shader = RadialGradient(
            cx, cy, r * (0.78f + pulse * 0.16f),
            intArrayOf(
                ColorUtils.setAlphaComponent(ringColor, if (isProtected) 110 else 35),
                Color.TRANSPARENT
            ),
            floatArrayOf(0.45f, 1f),
            Shader.TileMode.CLAMP
        )
        c.drawCircle(cx, cy, r, fillPaint)
        fillPaint.shader = null

        strokePaint.strokeCap = Paint.Cap.ROUND
        c.save()
        c.rotate(rot, cx, cy)
        for (i in 0 until rays) {
            val angle = Math.toRadians(i * (360.0 / rays))
            val isLong = i % 2 == 0
            val outer = r * (if (isLong) (0.86f + pulse * 0.10f) else (0.76f + (1f - pulse) * 0.08f))
            strokePaint.strokeWidth = if (isLong) 2.4f * dp else 1.5f * dp
            strokePaint.color = if (isLong) ringColor else ColorUtils.setAlphaComponent(monoShadeSoft(), 185)
            c.drawLine(
                cx + (cos(angle) * r * 0.64f).toFloat(),
                cy + (sin(angle) * r * 0.64f).toFloat(),
                cx + (cos(angle) * outer).toFloat(),
                cy + (sin(angle) * outer).toFloat(),
                strokePaint
            )
        }
        c.restore()

        drawCoreDisc(c, cx, cy, r * 0.56f, 3f * dp)
    }

    private fun drawPolygonPath(cx: Float, cy: Float, radius: Float, sides: Int, startDeg: Float) {
        workPath.reset()
        for (i in 0 until sides) {
            val rad = Math.toRadians(startDeg + i * (360.0 / sides))
            val px = cx + (cos(rad) * radius).toFloat()
            val py = cy + (sin(rad) * radius).toFloat()
            if (i == 0) workPath.moveTo(px, py) else workPath.lineTo(px, py)
        }
        workPath.close()
    }

    private fun drawPowerGlyph(c: Canvas, cx: Float, cy: Float, glyphR: Float, dp: Float) {
        iconPaint.color = ringColor
        iconPaint.strokeWidth = 3.8f * dp
        iconPaint.strokeJoin = Paint.Join.ROUND
        when (buttonIcon) {
            PowerButtonIcon.POWER -> {
                arcRect.set(cx - glyphR, cy - glyphR, cx + glyphR, cy + glyphR)
                c.drawArc(arcRect, -55f, 290f, false, iconPaint)
                c.drawLine(cx, cy - glyphR * 1.12f, cx, cy - glyphR * 0.12f, iconPaint)
            }
            PowerButtonIcon.SHIELD -> {
                workPath.reset()
                workPath.moveTo(cx, cy - glyphR * 1.08f)
                workPath.lineTo(cx + glyphR * 0.92f, cy - glyphR * 0.62f)
                workPath.lineTo(cx + glyphR * 0.78f, cy + glyphR * 0.25f)
                workPath.quadTo(cx + glyphR * 0.45f, cy + glyphR * 0.85f, cx, cy + glyphR * 1.10f)
                workPath.quadTo(cx - glyphR * 0.45f, cy + glyphR * 0.85f, cx - glyphR * 0.78f, cy + glyphR * 0.25f)
                workPath.lineTo(cx - glyphR * 0.92f, cy - glyphR * 0.62f)
                workPath.close()
                c.drawPath(workPath, iconPaint)
                // Inner checkmark
                c.drawLine(cx - glyphR * 0.34f, cy + glyphR * 0.04f, cx - glyphR * 0.06f, cy + glyphR * 0.32f, iconPaint)
                c.drawLine(cx - glyphR * 0.06f, cy + glyphR * 0.32f, cx + glyphR * 0.42f, cy - glyphR * 0.24f, iconPaint)
            }
            PowerButtonIcon.LOCK -> {
                // Shackle arch
                arcRect.set(cx - glyphR * 0.52f, cy - glyphR * 1.04f, cx + glyphR * 0.52f, cy - glyphR * 0.04f)
                c.drawArc(arcRect, 180f, 180f, false, iconPaint)
                c.drawLine(cx - glyphR * 0.52f, cy - glyphR * 0.54f, cx - glyphR * 0.52f, cy - glyphR * 0.14f, iconPaint)
                c.drawLine(cx + glyphR * 0.52f, cy - glyphR * 0.54f, cx + glyphR * 0.52f, cy - glyphR * 0.14f, iconPaint)
                // Body
                arcRect.set(cx - glyphR * 0.84f, cy - glyphR * 0.14f, cx + glyphR * 0.84f, cy + glyphR * 0.98f)
                c.drawRoundRect(arcRect, 4f * dp, 4f * dp, iconPaint)
                // Keyhole dot
                dotPaint.color = ringColor
                c.drawCircle(cx, cy + glyphR * 0.40f, 2.8f * dp, dotPaint)
            }
            PowerButtonIcon.BOLT -> {
                workPath.reset()
                workPath.moveTo(cx + glyphR * 0.16f, cy - glyphR * 1.12f)
                workPath.lineTo(cx - glyphR * 0.68f, cy + glyphR * 0.08f)
                workPath.lineTo(cx - glyphR * 0.02f, cy + glyphR * 0.08f)
                workPath.lineTo(cx - glyphR * 0.18f, cy + glyphR * 1.12f)
                workPath.lineTo(cx + glyphR * 0.68f, cy - glyphR * 0.08f)
                workPath.lineTo(cx + glyphR * 0.04f, cy - glyphR * 0.08f)
                workPath.close()
                c.drawPath(workPath, iconPaint)
            }
            PowerButtonIcon.NET -> {
                c.drawCircle(cx, cy, glyphR * 0.96f, iconPaint)
                arcRect.set(cx - glyphR * 0.46f, cy - glyphR * 0.96f, cx + glyphR * 0.46f, cy + glyphR * 0.96f)
                c.drawOval(arcRect, iconPaint)
                c.drawLine(cx - glyphR * 0.94f, cy, cx + glyphR * 0.94f, cy, iconPaint)
                c.drawLine(cx - glyphR * 0.82f, cy - glyphR * 0.46f, cx + glyphR * 0.82f, cy - glyphR * 0.46f, iconPaint)
                c.drawLine(cx - glyphR * 0.82f, cy + glyphR * 0.46f, cx + glyphR * 0.82f, cy + glyphR * 0.46f, iconPaint)
            }
        }
    }
}
