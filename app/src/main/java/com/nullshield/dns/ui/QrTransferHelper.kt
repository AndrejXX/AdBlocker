package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.widget.ZoomableFrameLayout

object QrTransferHelper {

    fun showExportQrDialog(context: Context, app: NullShieldApp, theme: AppThemeSpec) {
        val payload = app.configStore.exportCompactShareJson()
        val dp = context.resources.displayMetrics.density
        val sizePx = (240 * dp).toInt()
        val bmp = generateQrBitmap(payload, sizePx)

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            val pad = (18 * dp).toInt()
            setPadding(pad, pad, pad, pad)
            val bg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 20f * dp
                setColor(bg)
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 155))
            }
        }

        val title = TextView(context).apply {
            text = "QR Share · Rules & DNS"
            textSize = 17f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
        }
        val sub = TextView(context).apply {
            text = "Scan on another device or copy compact transfer code"
            textSize = 11f
            setTextColor(theme.textSecondary)
            gravity = Gravity.CENTER
            setPadding(0, (4 * dp).toInt(), 0, (12 * dp).toInt())
        }
        root.addView(title)
        root.addView(sub)

        if (bmp != null) {
            val qrView = ImageView(context).apply {
                setImageBitmap(bmp)
                setPadding((10 * dp).toInt(), (10 * dp).toInt(), (10 * dp).toInt(), (10 * dp).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 14f * dp
                    setColor(Color.WHITE)
                }
            }
            root.addView(qrView, LinearLayout.LayoutParams(sizePx, sizePx))
        }

        val btnRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setPadding(0, (14 * dp).toInt(), 0, 0)
        }
        val zoomRoot = ZoomableFrameLayout.wrapDialogContent(context, root)
        val dialog = MaterialAlertDialogBuilder(context).setView(zoomRoot).create()
        zoomRoot.attachBackReset(dialog)

        val btnCopy = TextView(context).apply {
            text = "COPY CODE"
            textSize = 12f
            setTypeface(typeface, Typeface.BOLD)
            val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
            setTextColor(onAccent)
            gravity = Gravity.CENTER
            setPadding((16 * dp).toInt(), (10 * dp).toInt(), (16 * dp).toInt(), (10 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.accent)
            }
            setOnClickListener {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("nullshield_qr", payload))
                Toast.makeText(context, "Transfer code copied (${payload.length} chars)", Toast.LENGTH_SHORT).show()
            }
        }
        val btnClose = TextView(context).apply {
            text = "Close"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            gravity = Gravity.CENTER
            setPadding((16 * dp).toInt(), (10 * dp).toInt(), (16 * dp).toInt(), (10 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.surfaceVariant)
                setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
            }
            setOnClickListener { dialog.dismiss() }
        }
        val lpGap = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginStart = (10 * dp).toInt()
        }
        btnRow.addView(btnClose)
        btnRow.addView(btnCopy, lpGap)
        root.addView(btnRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setLayout((context.resources.displayMetrics.widthPixels * 0.90f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    fun showImportCodeDialog(context: Context, app: NullShieldApp) {
        val input = EditText(context).apply {
            hint = "Paste scanned QR text or JSON code"
            minLines = 3
            maxLines = 6
            setPadding(40, 28, 40, 28)
        }
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cm?.primaryClip?.getItemAt(0)?.text?.toString()?.trim().orEmpty()
        if (clip.startsWith("{") && clip.endsWith("}")) input.setText(clip)

        NullShieldDialogBuilder(context)
            .setTitle("Import QR / Transfer Code")
            .setView(input)
            .setPositiveButton("Import") { _, _ ->
                val raw = input.text?.toString().orEmpty()
                app.configStore.importCompactShareJson(raw)
                    .onSuccess { msg -> Toast.makeText(context, msg, Toast.LENGTH_LONG).show() }
                    .onFailure { err -> Toast.makeText(context, "Invalid code: ${err.message}", Toast.LENGTH_LONG).show() }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun generateQrBitmap(content: String, sizePx: Int): Bitmap? {
        return try {
            val hints = mapOf(EncodeHintType.MARGIN to 1, EncodeHintType.CHARACTER_SET to "UTF-8")
            val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
            val pixels = IntArray(sizePx * sizePx)
            for (y in 0 until sizePx) {
                val rowOff = y * sizePx
                for (x in 0 until sizePx) {
                    pixels[rowOff + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
                }
            }
            Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
                setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
            }
        } catch (_: Exception) {
            null
        }
    }
}
