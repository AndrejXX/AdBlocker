package com.nullshield.dns.ui.widget

import android.animation.ValueAnimator
import android.app.Dialog
import android.content.Context
import android.util.AttributeSet
import android.os.SystemClock
import android.view.GestureDetector
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import kotlin.math.abs

class ZoomableFrameLayout @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : FrameLayout(context, attrs, defStyleAttr) {

    init {
        clipChildren = true
        clipToPadding = true
    }

    private var scaleFactor = 1.0f
    private var translateX = 0f
    private var translateY = 0f

    private var isPanning = false
    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var activePointerId = MotionEvent.INVALID_POINTER_ID
    private var sentCancelToChild = false
    private var resetAnimator: ValueAnimator? = null

    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop

    private val scaleDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
                resetAnimator?.cancel()
                return true
            }

            override fun onScale(detector: ScaleGestureDetector): Boolean {
                val target = zoomTarget() ?: return false
                val prevScale = scaleFactor
                val nextScale = (prevScale * detector.scaleFactor).coerceIn(MIN_SCALE, MAX_SCALE)
                if (abs(nextScale - prevScale) < 0.0005f) return true

                val fx = detector.focusX
                val fy = detector.focusY
                val contentX = (fx - translateX) / prevScale
                val contentY = (fy - translateY) / prevScale

                scaleFactor = nextScale
                translateX = fx - contentX * nextScale
                translateY = fy - contentY * nextScale
                clampTranslation(target)
                applyTransform(target)
                return true
            }

            override fun onScaleEnd(detector: ScaleGestureDetector) {
                if (scaleFactor < SNAP_RESET_THRESHOLD) {
                    resetZoom(animate = true)
                }
            }
        }
    )

    private val doubleTapDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onDoubleTap(e: MotionEvent): Boolean {
                if (isZoomed()) {
                    resetZoom(animate = true)
                    return true
                }
                return false
            }
        }
    )

    fun isZoomed(): Boolean = scaleFactor > 1.02f

    fun resetZoom(animate: Boolean = true) {
        val target = zoomTarget() ?: return
        resetAnimator?.cancel()
        if (!animate || (!isZoomed() && translateX == 0f && translateY == 0f)) {
            scaleFactor = 1.0f
            translateX = 0f
            translateY = 0f
            applyTransform(target)
            return
        }
        val startScale = scaleFactor
        val startTx = translateX
        val startTy = translateY
        resetAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 190L
            interpolator = DecelerateInterpolator(1.6f)
            addUpdateListener { anim ->
                val f = anim.animatedValue as Float
                scaleFactor = startScale + (1.0f - startScale) * f
                translateX = startTx * (1f - f)
                translateY = startTy * (1f - f)
                applyTransform(target)
            }
            start()
        }
    }

    fun attachBackReset(dialog: Dialog) {
        dialog.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP && isZoomed()) {
                resetZoom(animate = true)
                true
            } else {
                false
            }
        }
    }

    private fun zoomTarget(): View? = if (childCount > 0) getChildAt(0) else null

    private fun clampTranslation(target: View) {
        val w = width.toFloat().takeIf { it > 0f } ?: target.width.toFloat()
        val h = height.toFloat().takeIf { it > 0f } ?: target.height.toFloat()
        if (w <= 0f || h <= 0f || scaleFactor <= 1.0f) {
            translateX = 0f
            translateY = 0f
            return
        }
        val minTx = w * (1f - scaleFactor)
        val minTy = h * (1f - scaleFactor)
        translateX = translateX.coerceIn(minTx, 0f)
        translateY = translateY.coerceIn(minTy, 0f)
    }

    private fun applyTransform(target: View) {
        target.pivotX = 0f
        target.pivotY = 0f
        target.scaleX = scaleFactor
        target.scaleY = scaleFactor
        target.translationX = translateX
        target.translationY = translateY
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        zoomTarget()?.let {
            clampTranslation(it)
            applyTransform(it)
        }
    }

    private fun cancelChildTouches(sourceEvent: MotionEvent) {
        if (sentCancelToChild) return
        sentCancelToChild = true
        val now = SystemClock.uptimeMillis()
        val cancel = MotionEvent.obtain(now, now, MotionEvent.ACTION_CANCEL, sourceEvent.x, sourceEvent.y, 0)
        super.dispatchTouchEvent(cancel)
        cancel.recycle()
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val action = ev.actionMasked
        if (action == MotionEvent.ACTION_DOWN) {
            sentCancelToChild = false
            isPanning = false
            activePointerId = ev.getPointerId(0)
            lastTouchX = ev.x
            lastTouchY = ev.y
        }

        scaleDetector.onTouchEvent(ev)
        if (isZoomed()) {
            if (doubleTapDetector.onTouchEvent(ev)) {
                cancelChildTouches(ev)
                return true
            }
        }

        // Pinch gesture in progress (2+ fingers)
        if (ev.pointerCount >= 2 || scaleDetector.isInProgress) {
            cancelChildTouches(ev)
            if (action == MotionEvent.ACTION_POINTER_UP) {
                val upIndex = ev.actionIndex
                val newIdx = if (upIndex == 0) 1 else 0
                if (newIdx < ev.pointerCount) {
                    activePointerId = ev.getPointerId(newIdx)
                    lastTouchX = ev.getX(newIdx)
                    lastTouchY = ev.getY(newIdx)
                }
            }
            return true
        }

        // Single-finger panning while zoomed in
        if (isZoomed()) {
            when (action) {
                MotionEvent.ACTION_MOVE -> {
                    val idx = ev.findPointerIndex(activePointerId)
                    if (idx != -1) {
                        val x = ev.getX(idx)
                        val y = ev.getY(idx)
                        val dx = x - lastTouchX
                        val dy = y - lastTouchY
                        if (!isPanning && (abs(dx) > touchSlop || abs(dy) > touchSlop)) {
                            isPanning = true
                            cancelChildTouches(ev)
                        }
                        if (isPanning) {
                            zoomTarget()?.let { target ->
                                translateX += dx
                                translateY += dy
                                clampTranslation(target)
                                applyTransform(target)
                            }
                            lastTouchX = x
                            lastTouchY = y
                            return true
                        }
                    }
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    val wasPanning = isPanning
                    isPanning = false
                    activePointerId = MotionEvent.INVALID_POINTER_ID
                    if (wasPanning || sentCancelToChild) {
                        return true
                    }
                }
            }
        } else {
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                activePointerId = MotionEvent.INVALID_POINTER_ID
                if (sentCancelToChild) {
                    sentCancelToChild = false
                    return true
                }
            }
        }

        return super.dispatchTouchEvent(ev)
    }

    companion object {
        private const val MIN_SCALE = 1.0f
        private const val MAX_SCALE = 4.0f
        private const val SNAP_RESET_THRESHOLD = 1.04f

        fun wrapDialogContent(context: Context, content: View): ZoomableFrameLayout {
            (content.parent as? ViewGroup)?.removeView(content)
            val wrapper = ZoomableFrameLayout(context).apply {
                clipChildren = true
                clipToPadding = true
                val bg = content.background
                if (bg != null) {
                    background = bg
                    content.background = null
                    clipToOutline = true
                }
                layoutParams = ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            }
            wrapper.addView(
                content,
                LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            return wrapper
        }
    }
}
