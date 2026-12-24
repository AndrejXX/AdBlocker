package com.nullshield.dns.ui

import android.content.Context
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.R
import com.nullshield.dns.databinding.DialogPowerButtonPickerBinding
import com.nullshield.dns.databinding.ItemPowerButtonOptionBinding
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.PowerButtonIcon
import com.nullshield.dns.ui.widget.PowerButtonSpeed
import com.nullshield.dns.ui.widget.PowerButtonStyle
import com.nullshield.dns.ui.widget.PowerShieldView
import com.nullshield.dns.ui.widget.ZoomableFrameLayout

object PowerButtonPickerDialog {

    fun show(
        context: Context,
        theme: AppThemeSpec,
        currentStyleId: String,
        currentSpeedId: String = PowerButtonSpeed.NORMAL.id,
        currentIconId: String = PowerButtonIcon.POWER.id,
        onApply: (style: PowerButtonStyle, speed: PowerButtonSpeed, icon: PowerButtonIcon) -> Unit
    ) {
        val inflater = LayoutInflater.from(context)
        val b = DialogPowerButtonPickerBinding.inflate(inflater)
        val dp = context.resources.displayMetrics.density

        b.pbpDialogRoot.background = if (theme.isEditorial) {
            ThemeStyler.editorialDialogDrawable(context, theme)
        } else {
            val frameBg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
            GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 20f * dp
                setColor(frameBg)
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 155))
            }
        }
        b.tvPbpTitle.setTextColor(theme.textPrimary)
        b.tvPbpBadge.setTextColor(theme.accent)
        b.tvPbpBadge.background = ThemeStyler.pillDrawable(context, theme, theme.accentContainer, theme.accent)
        b.tvButtonPickerHint.setTextColor(theme.textSecondary)
        b.tvLabelSpeed.setTextColor(theme.textSecondary)
        b.tvLabelIcon.setTextColor(theme.textSecondary)

        b.btnPbpClose.setTextColor(theme.textSecondary)
        b.btnPbpClose.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
            setColor(theme.surfaceVariant)
            setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
        }
        val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
        b.btnPbpApply.setTextColor(theme.textPrimary)
        b.btnPbpApply.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = if (theme.isEditorial) 3f * dp else 12f * dp
            setColor(theme.surfaceVariant)
        }

        var selectedStyle = PowerButtonStyle.byId(currentStyleId)
        var selectedSpeed = PowerButtonSpeed.byId(currentSpeedId)
        var selectedIcon = PowerButtonIcon.byId(currentIconId)

        when (selectedSpeed) {
            PowerButtonSpeed.SLOW -> b.chipSpeedSlow.isChecked = true
            PowerButtonSpeed.NORMAL -> b.chipSpeedNormal.isChecked = true
            PowerButtonSpeed.FAST -> b.chipSpeedFast.isChecked = true
        }
        when (selectedIcon) {
            PowerButtonIcon.POWER -> b.chipIconPower.isChecked = true
            PowerButtonIcon.SHIELD -> b.chipIconShield.isChecked = true
            PowerButtonIcon.LOCK -> b.chipIconLock.isChecked = true
            PowerButtonIcon.BOLT -> b.chipIconBolt.isChecked = true
            PowerButtonIcon.NET -> b.chipIconNet.isChecked = true
        }

        val previews = mutableListOf<Pair<PowerButtonStyle, PowerShieldView>>()
        val rows = mutableListOf<Pair<PowerButtonStyle, ItemPowerButtonOptionBinding>>()

        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, b.root)
        val dialog = MaterialAlertDialogBuilder(context)
            .setView(zoomRoot)
            .create()
        zoomRoot.attachBackReset(dialog)

        fun refreshSelectionUI() {
            for ((st, row) in rows) {
                val isSelected = st == selectedStyle
                val fill = if (isSelected) ColorUtils.blendARGB(theme.surface, theme.accent, 0.16f) else theme.surface
                row.root.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (theme.isEditorial) 3f * dp else 14f * dp
                    setColor(fill)
                    setStroke(((if (isSelected) 2f else 1f) * dp).toInt().coerceAtLeast(1), if (isSelected) theme.accent else theme.outline)
                }
                row.tvButtonStyleName.setTextColor(if (isSelected) theme.accent else theme.textPrimary)
                if (isSelected) {
                    row.tvButtonActiveTag.visibility = View.VISIBLE
                    row.tvButtonActiveTag.background = ThemeStyler.pillDrawable(context, theme, theme.accentContainer, theme.accent)
                    row.tvButtonActiveTag.setTextColor(theme.accent)
                } else {
                    row.tvButtonActiveTag.visibility = View.GONE
                }
            }
        }

        fun refreshPreviews() {
            for ((st, view) in previews) {
                view.configure(theme, theme.accent, true, st.id, selectedSpeed.id, selectedIcon.id)
            }
        }

        for (style in PowerButtonStyle.entries) {
            val row = ItemPowerButtonOptionBinding.inflate(inflater, b.containerButtonOptions, false)
            row.previewButtonStyle.configure(theme, theme.accent, true, style.id, selectedSpeed.id, selectedIcon.id)
            row.tvButtonStyleName.text = style.displayName
            row.tvButtonStyleSub.text = style.subtitle
            row.tvButtonStyleSub.setTextColor(theme.textSecondary)

            row.root.setOnClickListener {
                selectedStyle = style
                refreshSelectionUI()
            }

            previews.add(style to row.previewButtonStyle)
            rows.add(style to row)
            b.containerButtonOptions.addView(row.root)
        }
        refreshSelectionUI()

        b.chipGroupButtonSpeed.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedSpeed = when (checkedIds.firstOrNull()) {
                R.id.chipSpeedSlow -> PowerButtonSpeed.SLOW
                R.id.chipSpeedFast -> PowerButtonSpeed.FAST
                else -> PowerButtonSpeed.NORMAL
            }
            refreshPreviews()
        }

        b.chipGroupButtonIcon.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedIcon = when (checkedIds.firstOrNull()) {
                R.id.chipIconShield -> PowerButtonIcon.SHIELD
                R.id.chipIconLock -> PowerButtonIcon.LOCK
                R.id.chipIconBolt -> PowerButtonIcon.BOLT
                R.id.chipIconNet -> PowerButtonIcon.NET
                else -> PowerButtonIcon.POWER
            }
            refreshPreviews()
        }

        b.btnPbpClose.setOnClickListener { dialog.dismiss() }
        b.btnPbpApply.isEnabled = true
        b.btnPbpApply.alpha = 1f
        b.btnPbpApply.setOnClickListener {
            onApply(selectedStyle, selectedSpeed, selectedIcon)
            dialog.dismiss()
        }

        dialog.setOnDismissListener {
            previews.forEach { it.second.stopAnim() }
            previews.clear()
        }

        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            val widthPx = (context.resources.displayMetrics.widthPixels * 0.92f).toInt()
            setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }
}
