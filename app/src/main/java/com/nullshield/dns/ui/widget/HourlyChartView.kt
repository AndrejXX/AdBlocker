package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View
import androidx.core.content.ContextCompat
import com.nullshield.dns.R
import com.nullshield.dns.data.DailyTrendPoint
import java.time.LocalTime
import kotlin.math.max

class HourlyChartView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var showSevenDayMode = false
    private var blockedData: List<Long> = List(24) { 0L }
    private var allowedData: List<Long> = List(24) { 0L }
    private var dailyPoints: List<DailyTrendPoint> = emptyList()
    private var accentColor: Int = ContextCompat.getColor(context, R.color.ba_green)

    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ba_surface_variant)
        style = Paint.Style.FILL
    }
    private val allowedPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ba_blue)
        alpha = 115
        style = Paint.Style.FILL
    }
    private val blockedPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ba_danger)
        style = Paint.Style.FILL
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ba_text_tertiary)
        textAlign = Paint.Align.CENTER
    }
    private val activeLabelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ba_text_primary)
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }

    private val rect = RectF()

    fun setData(blocked: List<Long>, allowed: List<Long>, accent: Int) {
        showSevenDayMode = false
        blockedData = if (blocked.size == 24) blocked else List(24) { 0L }
        allowedData = if (allowed.size == 24) allowed else List(24) { 0L }
        accentColor = accent
        invalidate()
    }

    fun setDailyData(points: List<DailyTrendPoint>, accent: Int) {
        showSevenDayMode = true
        dailyPoints = points
        accentColor = accent
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val dp = resources.displayMetrics.density
        labelPaint.textSize = 9.5f * dp
        activeLabelPaint.textSize = 9.5f * dp

        val bottomLabelHeight = 16f * dp
        val topPad = 4f * dp
        val chartHeight = (h - bottomLabelHeight - topPad).coerceAtLeast(12f * dp)

        if (showSevenDayMode) {
            drawSevenDayBars(canvas, w, h, dp, topPad, chartHeight)
        } else {
            drawHourlyBars(canvas, w, h, dp, topPad, chartHeight)
        }
    }

    private fun drawHourlyBars(
        canvas: Canvas,
        w: Float,
        h: Float,
        dp: Float,
        topPad: Float,
        chartHeight: Float
    ) {
        var maxTotal = 1L
        for (i in 0 until 24) {
            val sum = blockedData[i] + allowedData[i]
            if (sum > maxTotal) maxTotal = sum
        }

        val slotW = w / 24f
        val barGap = max(2f * dp, slotW * 0.28f)
        val barW = (slotW - barGap).coerceAtLeast(2f * dp)
        val radius = barW / 2f
        val currentHour = LocalTime.now().hour

        for (i in 0 until 24) {
            val left = i * slotW + (slotW - barW) / 2f
            val right = left + barW
            val bottom = topPad + chartHeight

            rect.set(left, topPad, right, bottom)
            canvas.drawRoundRect(rect, radius, radius, trackPaint)

            val allowed = allowedData[i]
            val blocked = blockedData[i]
            val total = allowed + blocked

            if (total > 0L) {
                val totalH = ((total.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(3f * dp)
                rect.set(left, bottom - totalH, right, bottom)
                canvas.drawRoundRect(rect, radius, radius, allowedPaint)

                if (blocked > 0L) {
                    val blockedH = ((blocked.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(3f * dp)
                    rect.set(left, bottom - blockedH, right, bottom)
                    canvas.drawRoundRect(rect, radius, radius, blockedPaint)
                }
            }

            if (i == 0 || i == 6 || i == 12 || i == 18 || i == 23) {
                val cx = i * slotW + slotW / 2f
                val paint = if (i == currentHour) activeLabelPaint else labelPaint
                canvas.drawText(String.format("%02d", i), cx, h - 2f * dp, paint)
            }
        }
    }

    private fun drawSevenDayBars(
        canvas: Canvas,
        w: Float,
        h: Float,
        dp: Float,
        topPad: Float,
        chartHeight: Float
    ) {
        val points = if (dailyPoints.size == 7) dailyPoints else List(7) { DailyTrendPoint("-", 0L, 0L) }
        var maxTotal = 1L
        for (p in points) {
            val sum = p.blocked + p.allowed
            if (sum > maxTotal) maxTotal = sum
        }

        val slotW = w / 7f
        val barW = (slotW * 0.42f).coerceIn(10f * dp, 22f * dp)
        val radius = 5f * dp

        points.forEachIndexed { idx, p ->
            val left = idx * slotW + (slotW - barW) / 2f
            val right = left + barW
            val bottom = topPad + chartHeight

            rect.set(left, topPad, right, bottom)
            canvas.drawRoundRect(rect, radius, radius, trackPaint)

            val total = p.blocked + p.allowed
            if (total > 0L) {
                val totalH = ((total.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(4f * dp)
                rect.set(left, bottom - totalH, right, bottom)
                canvas.drawRoundRect(rect, radius, radius, allowedPaint)

                if (p.blocked > 0L) {
                    val blockedH = ((p.blocked.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(4f * dp)
                    rect.set(left, bottom - blockedH, right, bottom)
                    canvas.drawRoundRect(rect, radius, radius, blockedPaint)
                }
            }

            val cx = idx * slotW + slotW / 2f
            val paint = if (idx == points.lastIndex) activeLabelPaint else labelPaint
            canvas.drawText(p.dayLabel, cx, h - 2f * dp, paint)
        }
    }
}
