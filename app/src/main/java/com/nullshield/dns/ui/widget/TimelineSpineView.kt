package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.util.AttributeSet
import android.view.View
import androidx.core.graphics.ColorUtils

class TimelineSpineView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var spineColor: Int = 0xFF2C2C2C.toInt()
    private var dotColor: Int = 0xFFE52D27.toInt()
    private var hideTop: Boolean = false
    private var hideBottom: Boolean = false
    private var highlightRing: Boolean = false

    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.BUTT
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }

    fun configure(
        spineColor: Int,
        dotColor: Int,
        hideTop: Boolean = false,
        hideBottom: Boolean = false,
        highlightRing: Boolean = false
    ) {
        if (this.spineColor == spineColor &&
            this.dotColor == dotColor &&
            this.hideTop == hideTop &&
            this.hideBottom == hideBottom &&
            this.highlightRing == highlightRing
        ) return
        this.spineColor = spineColor
        this.dotColor = dotColor
        this.hideTop = hideTop
        this.hideBottom = hideBottom
        this.highlightRing = highlightRing
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val dp = resources.displayMetrics.density
        val cx = w / 2f
        val cy = (h * 0.44f).coerceIn(8f * dp, h - 8f * dp)
        val dotR = 3.8f * dp

        linePaint.color = spineColor
        linePaint.strokeWidth = (1.25f * dp).coerceAtLeast(1f)
        if (!hideTop) {
            canvas.drawLine(cx, 0f, cx, (cy - dotR - 2f * dp).coerceAtLeast(0f), linePaint)
        }
        if (!hideBottom) {
            canvas.drawLine(cx, (cy + dotR + 2f * dp).coerceAtMost(h), cx, h, linePaint)
        }

        if (highlightRing) {
            ringPaint.color = ColorUtils.setAlphaComponent(dotColor, 55)
            canvas.drawCircle(cx, cy, dotR + 2.5f * dp, ringPaint)
        }
        dotPaint.color = dotColor
        canvas.drawCircle(cx, cy, dotR, dotPaint)
    }
}
