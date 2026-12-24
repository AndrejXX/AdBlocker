package com.nullshield.dns.ui

import android.app.Dialog
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.annotation.DrawableRes
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.R
import com.nullshield.dns.databinding.DialogStyledSheetBinding
import com.nullshield.dns.databinding.ItemStyledOptionBinding
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.widget.ZoomableFrameLayout
import com.nullshield.dns.ui.theme.ThemeStyler

data class StyledOptionItem(
    val id: String,
    val title: String,
    val subtitle: String = "",
    val description: String = "",
    val topBadge: String = "",
    val topBadgeHighlight: Boolean = false,
    val tag1: String = "",
    val tag2: String = "",
    val isActionRow: Boolean = false,
    val actionHint: String = "",
    @DrawableRes val actionIconRes: Int = 0
)

object StyledDialogHelper {

    fun showSingleChoice(
        context: Context,
        theme: AppThemeSpec,
        title: String,
        subtitle: String,
        headerPill: String = "",
        @DrawableRes iconRes: Int = R.drawable.ic_shield_filled,
        options: List<StyledOptionItem>,
        selectedId: String,
        applyButtonText: String = "APPLY",
        cancelButtonText: String = "Cancel",
        instantSelect: Boolean = false,
        onActionRowClick: ((StyledOptionItem) -> Unit)? = null,
        onApply: (StyledOptionItem) -> Unit
    ): Dialog {
        val inflater = LayoutInflater.from(context)
        val b = DialogStyledSheetBinding.inflate(inflater)
        val dp = context.resources.displayMetrics.density

        styleDialogFrame(b, theme, title, subtitle, headerPill, iconRes, dp)

        var currentSelectedId = selectedId
        val rowBindings = mutableListOf<Pair<StyledOptionItem, ItemStyledOptionBinding>>()

        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, b.root)
        val dialog = MaterialAlertDialogBuilder(context)
            .setView(zoomRoot)
            .create()
        zoomRoot.attachBackReset(dialog)

        fun refreshRowStyles() {
            for ((item, rb) in rowBindings) {
                val isSelected = !item.isActionRow && item.id == currentSelectedId
                applyOptionCardStyle(rb, item, isSelected, theme, dp)
            }
        }

        for (item in options) {
            val rb = ItemStyledOptionBinding.inflate(inflater, b.containerDialogOptions, false)
            bindOptionTexts(rb, item, theme, dp)
            rowBindings.add(item to rb)

            rb.optionCardRoot.setOnClickListener {
                if (item.isActionRow) {
                    dialog.dismiss()
                    onActionRowClick?.invoke(item)
                } else if (instantSelect) {
                    dialog.dismiss()
                    onApply(item)
                } else {
                    currentSelectedId = item.id
                    refreshRowStyles()
                }
            }
            b.containerDialogOptions.addView(rb.root)
        }

        refreshRowStyles()

        // Cap scroll height for long lists
        val maxScrollPx = (context.resources.displayMetrics.heightPixels * 0.54f).toInt()
        b.scrollDialogOptions.post {
            if (b.scrollDialogOptions.height > maxScrollPx) {
                val lp = b.scrollDialogOptions.layoutParams
                lp.height = maxScrollPx
                b.scrollDialogOptions.layoutParams = lp
            }
        }

        styleFooterButtons(b, theme, cancelButtonText, if (instantSelect) null else applyButtonText, dp)
        b.btnDialogCancel.setOnClickListener { dialog.dismiss() }
        b.btnDialogApply.setOnClickListener {
            val chosen = options.firstOrNull { !it.isActionRow && it.id == currentSelectedId }
            dialog.dismiss()
            if (chosen != null) onApply(chosen)
        }

        showTransparentDialog(dialog, context)
        return dialog
    }

    fun showMultiChoice(
        context: Context,
        theme: AppThemeSpec,
        title: String,
        subtitle: String,
        headerPill: String = "",
        @DrawableRes iconRes: Int = R.drawable.ic_shield_filled,
        options: List<StyledOptionItem>,
        initialSelectedIds: Set<String>,
        applyButtonText: String = "SAVE",
        cancelButtonText: String = "Cancel",
        extraActionRow: StyledOptionItem? = null,
        onExtraActionClick: (() -> Unit)? = null,
        onSave: (Set<String>) -> Unit
    ): Dialog {
        val inflater = LayoutInflater.from(context)
        val b = DialogStyledSheetBinding.inflate(inflater)
        val dp = context.resources.displayMetrics.density

        styleDialogFrame(b, theme, title, subtitle, headerPill, iconRes, dp)

        val selected = initialSelectedIds.toMutableSet()
        val rowBindings = mutableListOf<Pair<StyledOptionItem, ItemStyledOptionBinding>>()

        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, b.root)
        val dialog = MaterialAlertDialogBuilder(context)
            .setView(zoomRoot)
            .create()
        zoomRoot.attachBackReset(dialog)

        fun refreshRowStyles() {
            for ((item, rb) in rowBindings) {
                val isChecked = !item.isActionRow && item.id in selected
                applyOptionCardStyle(rb, item, isChecked, theme, dp)
            }
        }

        for (item in options) {
            val rb = ItemStyledOptionBinding.inflate(inflater, b.containerDialogOptions, false)
            bindOptionTexts(rb, item, theme, dp)
            rowBindings.add(item to rb)
            rb.optionCardRoot.setOnClickListener {
                if (item.id in selected) selected.remove(item.id) else selected.add(item.id)
                refreshRowStyles()
            }
            b.containerDialogOptions.addView(rb.root)
        }

        if (extraActionRow != null) {
            val rb = ItemStyledOptionBinding.inflate(inflater, b.containerDialogOptions, false)
            bindOptionTexts(rb, extraActionRow, theme, dp)
            rowBindings.add(extraActionRow to rb)
            rb.optionCardRoot.setOnClickListener {
                dialog.dismiss()
                onExtraActionClick?.invoke()
            }
            b.containerDialogOptions.addView(rb.root)
        }

        refreshRowStyles()

        val maxScrollPx = (context.resources.displayMetrics.heightPixels * 0.54f).toInt()
        b.scrollDialogOptions.post {
            if (b.scrollDialogOptions.height > maxScrollPx) {
                val lp = b.scrollDialogOptions.layoutParams
                lp.height = maxScrollPx
                b.scrollDialogOptions.layoutParams = lp
            }
        }

        styleFooterButtons(b, theme, cancelButtonText, applyButtonText, dp)
        b.btnDialogCancel.setOnClickListener { dialog.dismiss() }
        b.btnDialogApply.setOnClickListener {
            dialog.dismiss()
            onSave(selected.toSet())
        }

        showTransparentDialog(dialog, context)
        return dialog
    }

    private fun styleDialogFrame(
        b: DialogStyledSheetBinding,
        theme: AppThemeSpec,
        title: String,
        subtitle: String,
        headerPill: String,
        @DrawableRes iconRes: Int,
        dp: Float
    ) {
        b.dialogCardRoot.background = if (theme.isEditorial) {
            ThemeStyler.editorialDialogDrawable(b.root.context, theme)
        } else {
            val frameBg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
            val frameStroke = ColorUtils.setAlphaComponent(theme.accent, if (theme.isLight) 140 else 155)
            GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 20f * dp
                setColor(frameBg)
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), frameStroke)
            }
        }

        val isHudShield = (iconRes == R.drawable.ic_shield_filled)
        if (isHudShield) {
            b.badgeDialogIcon.background = null
            b.ivDialogIcon.clearColorFilter()
            b.ivDialogIcon.setImageResource(
                if (theme.isLight) R.drawable.ic_shield_hud_light else R.drawable.ic_shield_hud_dark
            )
            val iconSize = (36 * dp).toInt()
            b.ivDialogIcon.layoutParams = b.ivDialogIcon.layoutParams.apply {
                width = iconSize
                height = iconSize
            }
        } else if (theme.isEditorial) {
            b.badgeDialogIcon.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 4f * dp
                setColor(theme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
            b.ivDialogIcon.setImageResource(iconRes)
            b.ivDialogIcon.setColorFilter(theme.textPrimary)
        } else {
            val iconBg = ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.14f else 0.18f)
            b.badgeDialogIcon.background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(iconBg)
                setStroke((1f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 110))
            }
            b.ivDialogIcon.setImageResource(iconRes)
            b.ivDialogIcon.setColorFilter(theme.accent)
        }

        b.tvDialogTitle.text = title
        b.tvDialogTitle.setTextColor(theme.textPrimary)

        if (subtitle.isNotBlank()) {
            b.tvDialogSubtitle.visibility = View.VISIBLE
            b.tvDialogSubtitle.text = subtitle
            b.tvDialogSubtitle.setTextColor(theme.textSecondary)
        } else {
            b.tvDialogSubtitle.visibility = View.GONE
        }

        if (headerPill.isNotBlank()) {
            b.tvDialogHeaderPill.visibility = View.VISIBLE
            b.tvDialogHeaderPill.text = headerPill
            b.tvDialogHeaderPill.setTextColor(theme.textSecondary)
            b.tvDialogHeaderPill.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(theme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        } else {
            b.tvDialogHeaderPill.visibility = View.GONE
        }
    }

    private fun bindOptionTexts(
        rb: ItemStyledOptionBinding,
        item: StyledOptionItem,
        theme: AppThemeSpec,
        dp: Float
    ) {
        rb.tvOptionTitle.text = item.title

        if (item.isActionRow) {
            rb.radioOuter.visibility = View.GONE
            rb.radioInner.visibility = View.GONE
            rb.ivOptionLeadingIcon.visibility = View.VISIBLE
            rb.ivOptionLeadingIcon.setImageResource(
                if (item.actionIconRes != 0) item.actionIconRes else R.drawable.ic_nav_settings
            )
            rb.ivOptionLeadingIcon.setColorFilter(theme.textSecondary)
            rb.tvOptionChevron.visibility = View.VISIBLE
            rb.tvOptionChevron.setTextColor(theme.textSecondary)
            if (item.actionHint.isNotBlank()) {
                rb.tvOptionTopBadge.visibility = View.VISIBLE
                rb.tvOptionTopBadge.text = item.actionHint
                rb.tvOptionTopBadge.setTextColor(theme.textSecondary)
                rb.tvOptionTopBadge.background = null
            } else {
                rb.tvOptionTopBadge.visibility = View.GONE
            }
        } else {
            rb.radioOuter.visibility = View.VISIBLE
            rb.ivOptionLeadingIcon.visibility = View.GONE
            rb.tvOptionChevron.visibility = View.GONE
            if (item.topBadge.isNotBlank()) {
                rb.tvOptionTopBadge.visibility = View.VISIBLE
                rb.tvOptionTopBadge.text = item.topBadge
                val pillFill = if (item.topBadgeHighlight) {
                    ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.16f else 0.24f)
                } else {
                    theme.surfaceVariant
                }
                val pillStroke = if (item.topBadgeHighlight) {
                    ColorUtils.setAlphaComponent(theme.accent, 180)
                } else {
                    theme.outline
                }
                rb.tvOptionTopBadge.setTextColor(if (item.topBadgeHighlight) theme.accent else theme.textSecondary)
                rb.tvOptionTopBadge.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 999f
                    setColor(pillFill)
                    setStroke((1f * dp).toInt().coerceAtLeast(1), pillStroke)
                }
            } else {
                rb.tvOptionTopBadge.visibility = View.GONE
            }
        }

        if (item.subtitle.isNotBlank()) {
            rb.tvOptionSubtitle.visibility = View.VISIBLE
            rb.tvOptionSubtitle.text = item.subtitle
        } else {
            rb.tvOptionSubtitle.visibility = View.GONE
        }

        if (item.description.isNotBlank()) {
            rb.tvOptionDesc.visibility = View.VISIBLE
            rb.tvOptionDesc.text = item.description
            rb.tvOptionDesc.setTextColor(theme.textSecondary)
        } else {
            rb.tvOptionDesc.visibility = View.GONE
        }

        val hasTags = item.tag1.isNotBlank() || item.tag2.isNotBlank()
        rb.rowOptionTags.visibility = if (hasTags) View.VISIBLE else View.GONE
        if (item.tag1.isNotBlank()) {
            rb.tvOptionTag1.visibility = View.VISIBLE
            rb.tvOptionTag1.text = item.tag1
            rb.tvOptionTag1.setTextColor(theme.accent)
            rb.tvOptionTag1.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(ColorUtils.blendARGB(theme.surface, theme.accent, 0.14f))
                setStroke((1f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 110))
            }
        } else {
            rb.tvOptionTag1.visibility = View.GONE
        }
        if (item.tag2.isNotBlank()) {
            rb.tvOptionTag2.visibility = View.VISIBLE
            rb.tvOptionTag2.text = item.tag2
            rb.tvOptionTag2.setTextColor(theme.textSecondary)
            rb.tvOptionTag2.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(theme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        } else {
            rb.tvOptionTag2.visibility = View.GONE
        }
    }

    private fun applyOptionCardStyle(
        rb: ItemStyledOptionBinding,
        item: StyledOptionItem,
        isSelected: Boolean,
        theme: AppThemeSpec,
        dp: Float
    ) {
        val cardFill = when {
            isSelected -> ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.12f else 0.18f)
            item.isActionRow -> ColorUtils.blendARGB(theme.bg, theme.surface, 0.65f)
            else -> theme.surface
        }
        val cardStroke = if (isSelected) theme.accent else theme.outline
        val strokePx = ((if (isSelected) 1.6f else 1f) * dp).toInt().coerceAtLeast(1)

        rb.optionCardRoot.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 3f * dp else 14f * dp
            setColor(cardFill)
            setStroke(strokePx, cardStroke)
        }

        rb.tvOptionTitle.setTextColor(if (isSelected) theme.accent else theme.textPrimary)
        rb.tvOptionSubtitle.setTextColor(
            if (isSelected) ColorUtils.blendARGB(theme.textPrimary, theme.accent, 0.35f) else theme.textSecondary
        )

        if (!item.isActionRow) {
            rb.radioOuter.background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(if (isSelected) ColorUtils.setAlphaComponent(theme.accent, 35) else Color.TRANSPARENT)
                setStroke((2f * dp).toInt().coerceAtLeast(2), if (isSelected) theme.accent else theme.textTertiary)
            }
            if (isSelected) {
                rb.radioInner.visibility = View.VISIBLE
                rb.radioInner.background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(theme.accent)
                }
            } else {
                rb.radioInner.visibility = View.GONE
            }
        }
    }

    private fun styleFooterButtons(
        b: DialogStyledSheetBinding,
        theme: AppThemeSpec,
        cancelText: String,
        applyText: String?,
        dp: Float
    ) {
        b.btnDialogCancel.text = cancelText
        b.btnDialogCancel.setTextColor(theme.textSecondary)
        b.btnDialogCancel.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
            setColor(theme.surfaceVariant)
            setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
        }

        if (applyText != null) {
            b.btnDialogApply.visibility = View.VISIBLE
            b.btnDialogApply.text = applyText
            b.btnDialogApply.setTextColor(theme.textPrimary)
            b.btnDialogApply.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
                setColor(theme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        } else {
            b.btnDialogApply.visibility = View.GONE
        }
    }

    private fun showTransparentDialog(dialog: Dialog, context: Context) {
        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            val widthPx = (context.resources.displayMetrics.widthPixels * 0.92f).toInt()
            setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }
}
