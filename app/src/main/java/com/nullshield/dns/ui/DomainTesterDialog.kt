package com.nullshield.dns.ui

import android.content.Context
import android.view.LayoutInflater
import android.view.View
import androidx.core.content.ContextCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.databinding.DialogDomainTesterBinding

object DomainTesterDialog {

    fun show(context: Context, app: NullShieldApp, prefill: String = "") {
        val binding = DialogDomainTesterBinding.inflate(LayoutInflater.from(context))
        if (prefill.isNotBlank()) {
            binding.etTestDomain.setText(prefill)
        }

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle("Domain / Rule Tester")
            .setView(binding.root)
            .setPositiveButton("Test", null)
            .setNegativeButton("Close", null)
            .create()

        dialog.setOnShowListener {
            val testBtn = dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
            testBtn.setOnClickListener {
                val raw = binding.etTestDomain.text?.toString().orEmpty()
                val normalized = ConfigStore.normalizeDomain(raw)
                binding.boxTestResult.visibility = View.VISIBLE
                if (normalized == null) {
                    binding.tvTestVerdict.text = "INVALID DOMAIN"
                    binding.tvTestVerdict.setTextColor(ContextCompat.getColor(context, R.color.ba_orange))
                    binding.tvTestDetail.text = "Enter a valid hostname such as ads.doubleclick.net"
                    return@setOnClickListener
                }
                val res = app.domainEngine.explain(normalized)
                val verdictText = when {
                    res.reason == DnsReason.DNS_REWRITE || res.reason == DnsReason.SAFESEARCH ->
                        "REWRITTEN (${res.elapsedMicros} µs)"
                    res.action == DnsAction.BLOCKED -> "BLOCKED (${res.elapsedMicros} µs)"
                    else -> "ALLOWED (${res.elapsedMicros} µs)"
                }
                val verdictColor = when {
                    res.reason == DnsReason.DNS_REWRITE || res.reason == DnsReason.SAFESEARCH ->
                        ContextCompat.getColor(context, R.color.ba_purple)
                    res.action == DnsAction.BLOCKED -> ContextCompat.getColor(context, R.color.ba_danger)
                    else -> ContextCompat.getColor(context, R.color.ba_green)
                }
                binding.tvTestVerdict.text = verdictText
                binding.tvTestVerdict.setTextColor(verdictColor)
                binding.tvTestDetail.text = "Domain: ${res.domain}\nRule: ${res.matchedDetail}\nReason: ${res.reason.name}"
            }
        }

        dialog.show()
    }
}
