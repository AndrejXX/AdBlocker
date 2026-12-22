package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec

class LatencySparklineView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var samples: List<Long> = emptyList()
    private var theme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)

    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val linePath = Path()
    private val fillPath = Path()

    fun setSamples(values: List<Long>, spec: AppThemeSpec) {
        samples = values
        theme = spec
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f || samples.size < 2) return

        val dp = resources.displayMetrics.density
        val padY = 4f * dp
        val drawH = (h - padY * 2f).coerceAtLeast(8f)
        val maxVal = (samples.maxOrNull() ?: 100L).coerceAtLeast(50L).toFloat()
        val stepX = w / (samples.size - 1).coerceAtLeast(1)

        linePath.reset()
        fillPath.reset()

        var lastX = 0f
        var lastY = h - padY
        samples.forEachIndexed { idx, v ->
            val x = idx * stepX
            val y = padY + drawH * (1f - (v.toFloat() / maxVal).coerceIn(0f, 1f))
            if (idx == 0) {
                linePath.moveTo(x, y)
                fillPath.moveTo(x, h)
                fillPath.lineTo(x, y)
            } else {
                linePath.lineTo(x, y)
                fillPath.lineTo(x, y)
            }
            lastX = x
            lastY = y
        }
        fillPath.lineTo(lastX, h)
        fillPath.close()

        val iceBlue = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()
        fillPaint.shader = LinearGradient(
            0f, 0f, 0f, h,
            ColorUtils.setAlphaComponent(iceBlue, if (theme.isLight) 65 else 90),
            ColorUtils.setAlphaComponent(iceBlue, 0),
            Shader.TileMode.CLAMP
        )
        canvas.drawPath(fillPath, fillPaint)

        linePaint.strokeWidth = 2.2f * dp
        linePaint.color = iceBlue
        canvas.drawPath(linePath, linePaint)

        dotPaint.color = iceBlue
        canvas.drawCircle(lastX, lastY, 3.2f * dp, dotPaint)
    }
}
