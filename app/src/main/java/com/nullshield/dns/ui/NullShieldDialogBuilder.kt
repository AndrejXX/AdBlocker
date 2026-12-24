package com.nullshield.dns.ui

import android.content.Context
import android.content.DialogInterface
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.ZoomableFrameLayout

class NullShieldDialogBuilder(private val context: Context) {

    private var titleText: CharSequence? = null
    private var badgeText: String? = null
    private var messageText: CharSequence? = null
    private var customView: View? = null

    private var plainItems: Array<out CharSequence>? = null
    private var plainItemsListener: DialogInterface.OnClickListener? = null

    private var singleItems: Array<out CharSequence>? = null
    private var singleChecked: Int = -1
    private var singleListener: DialogInterface.OnClickListener? = null

    private var multiItems: Array<out CharSequence>? = null
    private var multiChecked: BooleanArray? = null
    private var multiListener: DialogInterface.OnMultiChoiceClickListener? = null

    private var posText: CharSequence? = null
    private var posListener: DialogInterface.OnClickListener? = null

    private var negText: CharSequence? = null
    private var negListener: DialogInterface.OnClickListener? = null

    private var neuText: CharSequence? = null
    private var neuListener: DialogInterface.OnClickListener? = null

    fun setTitle(title: CharSequence?): NullShieldDialogBuilder {
        titleText = title
        return this
    }

    fun setBadge(badge: String?): NullShieldDialogBuilder {
        badgeText = badge
        return this
    }

    fun setMessage(message: CharSequence?): NullShieldDialogBuilder {
        messageText = message
        return this
    }

    fun setView(view: View): NullShieldDialogBuilder {
        customView = view
        return this
    }

    fun setItems(items: Array<out CharSequence>, listener: DialogInterface.OnClickListener?): NullShieldDialogBuilder {
        plainItems = items
        plainItemsListener = listener
        return this
    }

    fun setSingleChoiceItems(
        items: Array<out CharSequence>,
        checkedItem: Int,
        listener: DialogInterface.OnClickListener?
    ): NullShieldDialogBuilder {
        singleItems = items
        singleChecked = checkedItem
        singleListener = listener
        return this
    }

    fun setMultiChoiceItems(
        items: Array<out CharSequence>,
        checkedItems: BooleanArray,
        listener: DialogInterface.OnMultiChoiceClickListener?
    ): NullShieldDialogBuilder {
        multiItems = items
        multiChecked = checkedItems
        multiListener = listener
        return this
    }

    fun setPositiveButton(text: CharSequence, listener: DialogInterface.OnClickListener?): NullShieldDialogBuilder {
        posText = text
        posListener = listener
        return this
    }

    fun setNegativeButton(text: CharSequence, listener: DialogInterface.OnClickListener?): NullShieldDialogBuilder {
        negText = text
        negListener = listener
        return this
    }

    fun setNeutralButton(text: CharSequence, listener: DialogInterface.OnClickListener?): NullShieldDialogBuilder {
        neuText = text
        neuListener = listener
        return this
    }

    fun create(): AlertDialog {
        val app = context.applicationContext as? NullShieldApp
        val cfg = app?.configStore?.current
        val theme = if (cfg != null) {
            AppThemeCatalog.resolveEffective(context, cfg)
        } else {
            AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
        }
        val dp = context.resources.displayMetrics.density

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (18 * dp).toInt()
            setPadding(pad, pad, pad, (16 * dp).toInt())
            background = if (theme.isEditorial) {
                ThemeStyler.editorialDialogDrawable(context, theme)
            } else {
                val frameBg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 20f * dp
                    setColor(frameBg)
                    setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 185))
                }
            }
        }

        // Header Row (Title + Pill Badge, matching Power Button Studio)
        val headerRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val tvTitle = TextView(context).apply {
            text = titleText ?: "NullShield"
            textSize = 17.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
            maxLines = 2
        }
        val autoBadge = badgeText ?: when {
            multiItems != null -> "${multiItems!!.size} OPTIONS"
            singleItems != null -> "${singleItems!!.size} OPTIONS"
            plainItems != null -> "${plainItems!!.size} ITEMS"
            customView != null -> "CONFIG"
            else -> "INFO"
        }
        val tvBadge = TextView(context).apply {
            text = autoBadge
            textSize = 9.5f
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            if (theme.isEditorial) {
                setTextColor(theme.textSecondary)
                setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
                background = ThemeStyler.pillDrawable(context, theme, theme.surfaceVariant, theme.outline)
            } else {
                setTextColor(theme.accent)
                setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
                background = ThemeStyler.pillDrawable(context, theme, theme.accentContainer, theme.accent)
            }
        }
        headerRow.addView(tvTitle, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        headerRow.addView(tvBadge, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginStart = (8 * dp).toInt()
        })
        root.addView(headerRow)

        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, root)
        val dialog = MaterialAlertDialogBuilder(context).setView(zoomRoot).create()
        zoomRoot.attachBackReset(dialog)

        // Message body inside a sleek rounded surface card
        messageText?.let { msg ->
            val msgCard = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                val p = (13 * dp).toInt()
                setPadding(p, p, p, p)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 14f * dp
                    setColor(theme.surface)
                    setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
                }
            }
            val tvMsg = TextView(context).apply {
                text = msg
                textSize = 13f
                setTextColor(theme.textSecondary)
                setLineSpacing(3f * dp, 1.08f)
                setTextIsSelectable(true)
            }
            msgCard.addView(tvMsg)

            val scroll = ScrollView(context).apply {
                overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
                addView(msgCard)
            }
            val maxMsgH = (context.resources.displayMetrics.heightPixels * 0.48f).toInt()
            root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (12 * dp).toInt()
            })
            scroll.post {
                if (scroll.height > maxMsgH) {
                    scroll.layoutParams = scroll.layoutParams.apply { height = maxMsgH }
                }
            }
        }

        // Custom View
        customView?.let { cv ->
            (cv.parent as? ViewGroup)?.removeView(cv)
            styleCustomViewTree(cv, theme, dp)
            val holder = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                addView(cv, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            }
            root.addView(holder, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (12 * dp).toInt()
            })
        }

        // Plain Items list (card rows)
        plainItems?.let { items ->
            val listBox = buildCardListContainer(dp)
            items.forEachIndexed { idx, label ->
                val row = buildOptionRow(label, isSelected = false, showIndicator = false, theme = theme, dp = dp)
                row.setOnClickListener {
                    dialog.dismiss()
                    plainItemsListener?.onClick(dialog, idx)
                }
                listBox.addView(row)
            }
            addCappedScroll(root, listBox, dp)
        }

        // Single Choice Items list (selectable card rows)
        singleItems?.let { items ->
            val listBox = buildCardListContainer(dp)
            val rowViews = ArrayList<LinearLayout>(items.size)
            var currentSel = singleChecked
            items.forEachIndexed { idx, label ->
                val row = buildOptionRow(label, isSelected = (idx == currentSel), showIndicator = true, theme = theme, dp = dp)
                rowViews.add(row)
                row.setOnClickListener {
                    currentSel = idx
                    rowViews.forEachIndexed { rIdx, rv ->
                        updateOptionRowStyle(rv, isSelected = (rIdx == currentSel), theme = theme, dp = dp)
                    }
                    singleListener?.onClick(dialog, idx)
                }
                listBox.addView(row)
            }
            addCappedScroll(root, listBox, dp)
        }

        // Multi Choice Items list (toggleable card rows)
        multiItems?.let { items ->
            val checkedArr = multiChecked ?: BooleanArray(items.size)
            val listBox = buildCardListContainer(dp)
            items.forEachIndexed { idx, label ->
                val row = buildOptionRow(label, isSelected = checkedArr.getOrElse(idx) { false }, showIndicator = true, theme = theme, dp = dp)
                row.setOnClickListener {
                    val next = !checkedArr[idx]
                    checkedArr[idx] = next
                    updateOptionRowStyle(row, isSelected = next, theme = theme, dp = dp)
                    multiListener?.onClick(dialog, idx, next)
                }
                listBox.addView(row)
            }
            addCappedScroll(root, listBox, dp)
        }

        // Footer Buttons (matching Power Button Studio: Close outlined + APPLY filled neon pill)
        if (posText != null || negText != null || neuText != null) {
            val footer = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.END or Gravity.CENTER_VERTICAL
            }

            neuText?.let { txt ->
                val btn = makeFooterButton(txt.toString(), isPrimary = false, accentText = true, theme = theme, dp = dp)
                btn.setOnClickListener {
                    neuListener?.onClick(dialog, DialogInterface.BUTTON_NEUTRAL)
                    dialog.dismiss()
                }
                footer.addView(btn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, (38 * dp).toInt()))
            }

            negText?.let { txt ->
                val btn = makeFooterButton(txt.toString(), isPrimary = false, accentText = false, theme = theme, dp = dp)
                btn.setOnClickListener {
                    negListener?.onClick(dialog, DialogInterface.BUTTON_NEGATIVE)
                    dialog.dismiss()
                }
                footer.addView(btn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, (38 * dp).toInt()).apply {
                    marginStart = if (footer.childCount > 0) (8 * dp).toInt() else 0
                })
            }

            posText?.let { txt ->
                val btn = makeFooterButton(txt.toString().uppercase(), isPrimary = true, accentText = false, theme = theme, dp = dp)
                btn.setOnClickListener {
                    posListener?.onClick(dialog, DialogInterface.BUTTON_POSITIVE)
                    dialog.dismiss()
                }
                footer.addView(btn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, (38 * dp).toInt()).apply {
                    marginStart = if (footer.childCount > 0) (10 * dp).toInt() else 0
                })
            }

            root.addView(footer, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (14 * dp).toInt()
            })
        }

        dialog.setOnShowListener {
            dialog.window?.apply {
                setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
                val widthPx = (context.resources.displayMetrics.widthPixels * 0.92f).toInt()
                setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
        }

        return dialog
    }

    fun show(): AlertDialog {
        val d = create()
        d.show()
        return d
    }

    private fun buildCardListContainer(dp: Float): LinearLayout {
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, (2 * dp).toInt(), 0, (2 * dp).toInt())
        }
    }

    private fun addCappedScroll(root: LinearLayout, content: View, dp: Float) {
        val scroll = ScrollView(context).apply {
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(content)
        }
        val maxH = (context.resources.displayMetrics.heightPixels * 0.48f).toInt()
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = (12 * dp).toInt()
        })
        scroll.post {
            if (scroll.height > maxH) {
                scroll.layoutParams = scroll.layoutParams.apply { height = maxH }
            }
        }
    }

    private fun buildOptionRow(
        label: CharSequence,
        isSelected: Boolean,
        showIndicator: Boolean,
        theme: AppThemeSpec,
        dp: Float
    ): LinearLayout {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            setPadding((12 * dp).toInt(), (11 * dp).toInt(), (12 * dp).toInt(), (11 * dp).toInt())
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (8 * dp).toInt()
            }
        }

        if (showIndicator) {
            val dot = View(context).apply {
                tag = "indicator"
                layoutParams = LinearLayout.LayoutParams((16 * dp).toInt(), (16 * dp).toInt()).apply {
                    marginEnd = (10 * dp).toInt()
                }
            }
            row.addView(dot)
        }

        val tv = TextView(context).apply {
            tag = "label"
            text = label
            textSize = 13.5f
            setTypeface(typeface, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        row.addView(tv)

        updateOptionRowStyle(row, isSelected, theme, dp)
        return row
    }

    private fun updateOptionRowStyle(row: LinearLayout, isSelected: Boolean, theme: AppThemeSpec, dp: Float) {
        val fill = if (isSelected) ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.12f else 0.18f) else theme.surface
        val stroke = if (isSelected) theme.accent else theme.outline
        val strokePx = ((if (isSelected) 2f else 1f) * dp).toInt().coerceAtLeast(1)
        row.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 13f * dp
            setColor(fill)
            setStroke(strokePx, stroke)
        }
        row.findViewWithTag<TextView>("label")?.setTextColor(if (isSelected) theme.accent else theme.textPrimary)
        row.findViewWithTag<View>("indicator")?.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(if (isSelected) theme.accent else Color.TRANSPARENT)
            setStroke((2f * dp).toInt().coerceAtLeast(2), if (isSelected) theme.accent else theme.textTertiary)
        }
    }

    private fun makeFooterButton(
        label: String,
        isPrimary: Boolean,
        accentText: Boolean,
        theme: AppThemeSpec,
        dp: Float
    ): TextView {
        return TextView(context).apply {
            text = label
            textSize = if (isPrimary) 12f else 12.5f
            if (isPrimary) typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding((16 * dp).toInt(), 0, (16 * dp).toInt(), 0)
            if (isPrimary) {
                setTextColor(theme.textPrimary)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
                }
            } else {
                setTextColor(if (accentText) theme.info else theme.textSecondary)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
                }
            }
        }
    }

    private fun styleCustomViewTree(v: View, theme: AppThemeSpec, dp: Float) {
        when (v) {
            is EditText -> {
                v.setTextColor(theme.textPrimary)
                v.setHintTextColor(theme.textTertiary)
                val padH = (12 * dp).toInt()
                val padV = (10 * dp).toInt()
                v.setPadding(padH, padV, padH, padV)
                v.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
                    setColor(theme.surfaceVariant)
                    setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
                }
                val lp = v.layoutParams
                if (lp is ViewGroup.MarginLayoutParams && lp.bottomMargin == 0) {
                    lp.bottomMargin = (8 * dp).toInt()
                }
            }
            is CheckBox -> v.setTextColor(theme.textPrimary)
            is RadioButton -> v.setTextColor(theme.textPrimary)
            is ViewGroup -> {
                for (i in 0 until v.childCount) {
                    styleCustomViewTree(v.getChildAt(i), theme, dp)
                }
            }
        }
    }
}
