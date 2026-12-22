package com.nullshield.dns.ui.widget

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View
import androidx.core.graphics.ColorUtils
import com.nullshield.dns.data.DailyTrendPoint
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import java.time.LocalTime
import kotlin.math.max

class HourlyChartView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private enum class ChartRange { HOURS_24, DAYS_7, DAYS_30 }

    private var theme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var chartRange = ChartRange.HOURS_24
    private var blockedData: List<Long> = List(24) { 0L }
    private var allowedData: List<Long> = List(24) { 0L }
    private var dailyPoints: List<DailyTrendPoint> = emptyList()

    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val allowedPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val blockedPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textAlign = Paint.Align.CENTER }
    private val activeLabelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }

    private val rect = RectF()

    private fun applyPalette(spec: AppThemeSpec) {
        theme = spec
        trackPaint.color = spec.surfaceVariant
        allowedPaint.color = if (spec.isEditorial) {
            if (spec.isLight) 0xFFC5C9CF.toInt() else 0xFF4A4A4A.toInt()
        } else {
            ColorUtils.setAlphaComponent(spec.accentSecondary, if (spec.isLight) 165 else 135)
        }
        blockedPaint.color = spec.danger
        labelPaint.color = spec.textTertiary
        activeLabelPaint.color = spec.textPrimary
    }

    fun setData(blocked: List<Long>, allowed: List<Long>, spec: AppThemeSpec) {
        applyPalette(spec)
        chartRange = ChartRange.HOURS_24
        blockedData = if (blocked.size == 24) blocked else List(24) { 0L }
        allowedData = if (allowed.size == 24) allowed else List(24) { 0L }
        invalidate()
    }

    fun setDailyData(points: List<DailyTrendPoint>, spec: AppThemeSpec) {
        applyPalette(spec)
        chartRange = ChartRange.DAYS_7
        dailyPoints = points
        invalidate()
    }

    fun setMonthlyData(points: List<DailyTrendPoint>, spec: AppThemeSpec) {
        applyPalette(spec)
        chartRange = ChartRange.DAYS_30
        dailyPoints = points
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

        when (chartRange) {
            ChartRange.HOURS_24 -> drawHourlyBars(canvas, w, h, dp, topPad, chartHeight)
            ChartRange.DAYS_7 -> drawDailyBars(canvas, w, h, dp, topPad, chartHeight, expectedCount = 7, sparseLabels = false)
            ChartRange.DAYS_30 -> drawDailyBars(canvas, w, h, dp, topPad, chartHeight, expectedCount = 30, sparseLabels = true)
        }
    }

    private fun drawHourlyBars(canvas: Canvas, w: Float, h: Float, dp: Float, topPad: Float, chartHeight: Float) {
        var maxTotal = 1L
        for (i in 0 until 24) {
            val sum = blockedData[i] + allowedData[i]
            if (sum > maxTotal) maxTotal = sum
        }

        val slotW = w / 24f
        val barGap = max(2f * dp, slotW * 0.28f)
        val barW = (slotW - barGap).coerceAtLeast(2f * dp)
        val radius = if (theme.cardCornerDp <= 8f) 2f * dp else barW / 2f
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

    private fun drawDailyBars(
        canvas: Canvas,
        w: Float,
        h: Float,
        dp: Float,
        topPad: Float,
        chartHeight: Float,
        expectedCount: Int,
        sparseLabels: Boolean
    ) {
        val points = if (dailyPoints.size == expectedCount) {
            dailyPoints
        } else {
            List(expectedCount) { DailyTrendPoint("-", 0L, 0L) }
        }
        var maxTotal = 1L
        for (p in points) {
            val sum = p.blocked + p.allowed
            if (sum > maxTotal) maxTotal = sum
        }

        val slotW = w / expectedCount.toFloat()
        val barW = if (sparseLabels) {
            (slotW * 0.66f).coerceIn(2.5f * dp, 9f * dp)
        } else {
            (slotW * 0.42f).coerceIn(10f * dp, 22f * dp)
        }
        val radius = if (sparseLabels || theme.cardCornerDp <= 8f) 2f * dp else 5f * dp

        points.forEachIndexed { idx, p ->
            val left = idx * slotW + (slotW - barW) / 2f
            val right = left + barW
            val bottom = topPad + chartHeight

            rect.set(left, topPad, right, bottom)
            canvas.drawRoundRect(rect, radius, radius, trackPaint)

            val total = p.blocked + p.allowed
            if (total > 0L) {
                val totalH = ((total.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(3f * dp)
                rect.set(left, bottom - totalH, right, bottom)
                canvas.drawRoundRect(rect, radius, radius, allowedPaint)

                if (p.blocked > 0L) {
                    val blockedH = ((p.blocked.toFloat() / maxTotal.toFloat()) * chartHeight).coerceAtLeast(3f * dp)
                    rect.set(left, bottom - blockedH, right, bottom)
                    canvas.drawRoundRect(rect, radius, radius, blockedPaint)
                }
            }

            val showLabel = !sparseLabels || idx == 0 || idx == 7 || idx == 14 || idx == 21 || idx == points.lastIndex
            if (showLabel) {
                val cx = idx * slotW + slotW / 2f
                val paint = if (idx == points.lastIndex) activeLabelPaint else labelPaint
                canvas.drawText(p.dayLabel, cx, h - 2f * dp, paint)
            }
        }
    }
}
