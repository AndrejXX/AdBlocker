package com.nullshield.dns.ui

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.databinding.DialogPowerButtonPickerBinding
import com.nullshield.dns.databinding.ItemPowerButtonOptionBinding
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.PowerButtonStyle
import com.nullshield.dns.ui.widget.PowerShieldView

object PowerButtonPickerDialog {

    fun show(
        context: Context,
        theme: AppThemeSpec,
        currentStyleId: String,
        onSelect: (PowerButtonStyle) -> Unit
    ) {
        val inflater = LayoutInflater.from(context)
        val dlgBinding = DialogPowerButtonPickerBinding.inflate(inflater)
        dlgBinding.tvButtonPickerHint.setTextColor(theme.textSecondary)

        val previews = mutableListOf<PowerShieldView>()
        val activeStyle = PowerButtonStyle.byId(currentStyleId)
        val dp = context.resources.displayMetrics.density

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle("Power Button Animation (20 Styles)")
            .setView(dlgBinding.root)
            .setNegativeButton("Close", null)
            .create()

        for (style in PowerButtonStyle.entries) {
            val row = ItemPowerButtonOptionBinding.inflate(inflater, dlgBinding.containerButtonOptions, false)
            val isSelected = style == activeStyle

            row.root.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = theme.cardCornerDp.coerceIn(6f, 16f) * dp
                setColor(theme.bg)
                setStroke(
                    ((if (isSelected) 2f else 1f) * dp).toInt().coerceAtLeast(1),
                    if (isSelected) theme.accent else theme.outline
                )
            }

            row.previewButtonStyle.configure(theme, theme.accent, true, style.id)
            previews.add(row.previewButtonStyle)

            row.tvButtonStyleName.text = style.displayName
            row.tvButtonStyleName.setTextColor(theme.textPrimary)
            row.tvButtonStyleSub.text = style.subtitle
            row.tvButtonStyleSub.setTextColor(theme.textSecondary)

            if (isSelected) {
                row.tvButtonActiveTag.visibility = View.VISIBLE
                row.tvButtonActiveTag.background = ThemeStyler.pillDrawable(context, theme, theme.accentContainer, theme.accent)
                row.tvButtonActiveTag.setTextColor(theme.accent)
            } else {
                row.tvButtonActiveTag.visibility = View.GONE
            }

            row.root.setOnClickListener {
                onSelect(style)
                dialog.dismiss()
            }

            dlgBinding.containerButtonOptions.addView(row.root)
        }

        dialog.setOnDismissListener {
            previews.forEach { it.stopAnim() }
            previews.clear()
        }

        dialog.show()
    }
}
