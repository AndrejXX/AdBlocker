package com.nullshield.dns.ui

import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.BuildConfig
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AccentColor
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.ShizukuDotPresets
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.databinding.DialogCustomDnsBinding
import com.nullshield.dns.databinding.FragmentSettingsBinding
import com.nullshield.dns.shizuku.ShizukuManager
import com.nullshield.dns.shizuku.ShizukuStatus
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import kotlinx.coroutines.launch
import java.util.Locale

class SettingsFragment : Fragment() {

    private var _binding: FragmentSettingsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var suppressUiListeners = false

    private val exportJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val json = app.configStore.exportJson()
            requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
            }
            Toast.makeText(requireContext(), "Backup JSON exported", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Export failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private val importJsonLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val content = requireContext().contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            if (content != null) {
                val res = app.configStore.importJson(content)
                if (res.isSuccess) {
                    SyncScheduler.scheduleDaily(requireContext(), app.configStore.current.syncWifiOnly)
                    NullShieldVpnService.reload(requireContext())
                    Toast.makeText(requireContext(), "Backup restored — tap Sync Now in Filters", Toast.LENGTH_LONG).show()
                } else {
                    Toast.makeText(requireContext(), "Invalid backup JSON", Toast.LENGTH_LONG).show()
                }
            }
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Import failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentSettingsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.tvVersionFooter.text = "NullShield v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"

        setupCrashLogButton()
        setupAccentSwatches()
        setupShizukuControls()
        setupEngineControls()

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg -> renderConfig(cfg) }
                }
                launch {
                    app.shizukuManager.status.collect { st -> renderShizukuStatus(st) }
                }
            }
        }
    }

    private fun setupCrashLogButton() {
        val crashFile = app.getLastCrashFile()
        if (crashFile.exists() && crashFile.length() > 0L) {
            binding.btnViewCrashLog.visibility = View.VISIBLE
            binding.btnViewCrashLog.setOnClickListener {
                val txt = runCatching { crashFile.readText(Charsets.UTF_8) }.getOrDefault("Unable to read log")
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle("Last Crash Report")
                    .setMessage(txt)
                    .setPositiveButton("Close", null)
                    .setNeutralButton("Clear") { _, _ ->
                        crashFile.delete()
                        binding.btnViewCrashLog.visibility = View.GONE
                    }
                    .show()
            }
        }
    }

    private fun setupAccentSwatches() {
        val dp = resources.displayMetrics.density
        val borderColor = ContextCompat.getColor(requireContext(), R.color.ba_outline)
        val pairs = listOf(
            binding.swatchGreen to AccentColor.GREEN,
            binding.swatchBlue to AccentColor.BLUE,
            binding.swatchPurple to AccentColor.PURPLE,
            binding.swatchOrange to AccentColor.ORANGE,
            binding.swatchPink to AccentColor.PINK,
            binding.swatchTeal to AccentColor.TEAL,
            binding.swatchGrey to AccentColor.GREY
        )
        for ((swatchView, accent) in pairs) {
            swatchView.background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(accent.primaryHex)
                setStroke((2f * dp).toInt(), borderColor)
            }
            swatchView.setOnClickListener {
                app.configStore.update { it.copy(accentColor = accent) }
            }
        }
    }

    private fun setupShizukuControls() {
        binding.btnShizukuAction.setOnClickListener {
            val st = app.shizukuManager.refreshStatusSync()
            when {
                !st.installed -> {
                    Toast.makeText(
                        requireContext(),
                        "Install Shizuku app and start via Wireless Debugging",
                        Toast.LENGTH_LONG
                    ).show()
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://shizuku.rikka.app/")))
                    } catch (_: Exception) {
                    }
                }
                !st.binderAlive -> {
                    val launch = requireContext().packageManager.getLaunchIntentForPackage("moe.shizuku.privileged.api")
                    if (launch != null) {
                        startActivity(launch)
                    } else {
                        Toast.makeText(requireContext(), "Open Shizuku > Authorized apps and enable NullShield", Toast.LENGTH_LONG).show()
                    }
                }
                !st.permissionGranted -> {
                    val requested = app.shizukuManager.requestPermission()
                    if (!requested) {
                        Toast.makeText(requireContext(), "Unable to request Shizuku permission", Toast.LENGTH_SHORT).show()
                    }
                }
                else -> {
                    viewLifecycleOwner.lifecycleScope.launch {
                        app.shizukuManager.refreshExtendedSystemState()
                        Toast.makeText(requireContext(), "Shizuku status refreshed", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }

        binding.switchShizukuAutoPrivateDns.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(shizukuAutoPrivateDns = isChecked) }
        }

        binding.rowShizukuDotHost.setOnClickListener {
            showShizukuDotHostDialog()
        }

        binding.rowShizukuBattery.setOnClickListener {
            if (app.shizukuManager.isIgnoringBatteryOptimizationsNative()) {
                Toast.makeText(requireContext(), "NullShield is already whitelisted", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val st = app.shizukuManager.refreshStatusSync()
            if (!st.isReady) {
                requestNativeBatteryExemption()
                return@setOnClickListener
            }
            binding.tvBatteryWhitelistBadge.text = "…"
            viewLifecycleOwner.lifecycleScope.launch {
                val ok = app.shizukuManager.whitelistBatteryOptimization()
                if (ok) {
                    Toast.makeText(requireContext(), "NullShield added to battery whitelist", Toast.LENGTH_SHORT).show()
                } else {
                    requestNativeBatteryExemption()
                }
            }
        }
    }

    private fun setupEngineControls() {
        binding.rowUpstreamDns.setOnClickListener { showUpstreamSelectorDialog() }
        binding.rowBlockMode.setOnClickListener { showBlockModeDialog() }

        binding.switchIpv6.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(ipv6Enabled = isChecked) }
            NullShieldVpnService.reload(requireContext())
        }

        binding.switchAutoBoot.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoStartOnBoot = isChecked) }
        }

        binding.switchAutoCaptive.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoPauseCaptivePortal = isChecked) }
        }

        binding.btnExportJson.setOnClickListener {
            exportJsonLauncher.launch("nullshield-backup-v${BuildConfig.VERSION_NAME}.json")
        }

        binding.btnImportJson.setOnClickListener {
            importJsonLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
        }
    }

    private fun renderConfig(cfg: AppConfig) {
        suppressUiListeners = true

        binding.switchShizukuAutoPrivateDns.isChecked = cfg.shizukuAutoPrivateDns
        binding.tvShizukuDotHost.text = cfg.shizukuDotHost

        binding.tvAccentColorName.text = cfg.accentColor.displayName.uppercase(Locale.US)
        binding.tvAccentColorName.setTextColor(cfg.accentColor.primaryHex)
        binding.checkGreen.visibility = if (cfg.accentColor == AccentColor.GREEN) View.VISIBLE else View.GONE
        binding.checkBlue.visibility = if (cfg.accentColor == AccentColor.BLUE) View.VISIBLE else View.GONE
        binding.checkPurple.visibility = if (cfg.accentColor == AccentColor.PURPLE) View.VISIBLE else View.GONE
        binding.checkOrange.visibility = if (cfg.accentColor == AccentColor.ORANGE) View.VISIBLE else View.GONE
        binding.checkPink.visibility = if (cfg.accentColor == AccentColor.PINK) View.VISIBLE else View.GONE
        binding.checkTeal.visibility = if (cfg.accentColor == AccentColor.TEAL) View.VISIBLE else View.GONE
        binding.checkGrey.visibility = if (cfg.accentColor == AccentColor.GREY) View.VISIBLE else View.GONE

        binding.switchIpv6.isChecked = cfg.ipv6Enabled
        binding.switchAutoBoot.isChecked = cfg.autoStartOnBoot
        binding.switchAutoCaptive.isChecked = cfg.autoPauseCaptivePortal

        val upstream = UpstreamPresets.resolve(cfg)
        binding.tvCurrentUpstream.text = upstream.name
        binding.tvCurrentBlockMode.text = if (cfg.blockMode == BlockMode.ZERO_IP) {
            "0.0.0.0 / :: (Zero IP, instant)"
        } else {
            "NXDOMAIN (RFC negative response)"
        }

        suppressUiListeners = false
    }

    private fun renderShizukuStatus(st: ShizukuStatus) {
        val ctx = requireContext()
        val accent = app.configStore.current.accentColor
        binding.tvShizukuStatusTitle.text = "Shizuku: ${st.privilegeLabel}"

        when {
            st.isReady -> {
                if (st.lastError.isNotBlank()) {
                    binding.tvShizukuStatusDesc.text = "ADB error: ${st.lastError}"
                    binding.tvShizukuStatusDesc.setTextColor(ContextCompat.getColor(ctx, R.color.ba_orange))
                } else {
                    val dnsInfo = if (st.privateDnsMode == "hostname" && st.privateDnsSpecifier.isNotBlank()) {
                        "System Private DNS: ${st.privateDnsSpecifier}"
                    } else {
                        "System Private DNS: ${st.privateDnsMode.ifBlank { "auto" }}"
                    }
                    binding.tvShizukuStatusDesc.text = dnsInfo
                    binding.tvShizukuStatusDesc.setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_secondary))
                }
                binding.btnShizukuAction.text = "Refresh"
                binding.btnShizukuAction.setTextColor(accent.primaryHex)
            }
            st.binderAlive && !st.permissionGranted -> {
                binding.tvShizukuStatusDesc.text = "Binder active — enable NullShield in Shizuku > Authorized apps or tap Authorize."
                binding.btnShizukuAction.text = "Authorize"
                binding.btnShizukuAction.setTextColor(ContextCompat.getColor(ctx, R.color.ba_orange))
            }
            st.installed -> {
                binding.tvShizukuStatusDesc.text = "Shizuku installed (binder not bound yet). Open Shizuku or tap Refresh."
                binding.btnShizukuAction.text = "Open App"
                binding.btnShizukuAction.setTextColor(ContextCompat.getColor(ctx, R.color.ba_blue))
            }
            else -> {
                binding.tvShizukuStatusDesc.text = "Optional: install Shizuku for auto Private DNS & VPN-Free DoT mode."
                binding.btnShizukuAction.text = "Get App"
                binding.btnShizukuAction.setTextColor(ContextCompat.getColor(ctx, R.color.ba_blue))
            }
        }

        if (st.batteryWhitelisted) {
            binding.tvBatteryWhitelistStatus.text = "Exempted from Android Doze / battery killer"
            binding.tvBatteryWhitelistBadge.text = "ACTIVE"
            binding.tvBatteryWhitelistBadge.setTextColor(accent.primaryHex)
        } else {
            binding.tvBatteryWhitelistStatus.text = "Tap to exempt NullShield via Shizuku (deviceidle)"
            binding.tvBatteryWhitelistBadge.text = "APPLY"
            binding.tvBatteryWhitelistBadge.setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_primary))
        }
    }

    private fun showShizukuDotHostDialog() {
        val presets = ShizukuDotPresets.ALL
        val labels = presets.map { "${it.name}\n${it.host}" }.toTypedArray() + "Custom DoT Hostname…"
        val currentHost = app.configStore.current.shizukuDotHost
        val selectedIdx = presets.indexOfFirst { it.host.equals(currentHost, ignoreCase = true) }
            .let { if (it >= 0) it else presets.size }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("VPN-Free Private DNS Host")
            .setSingleChoiceItems(labels, selectedIdx) { dialog, which ->
                dialog.dismiss()
                if (which == presets.size) {
                    showCustomDotHostInputDialog()
                } else {
                    applyNewShizukuDotHost(presets[which].host)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showCustomDotHostInputDialog() {
        val input = EditText(requireContext()).apply {
            hint = "e.g. dns.adguard-dns.com"
            setText(app.configStore.current.shizukuDotHost)
            setPadding(48, 32, 48, 32)
            setTextColor(ContextCompat.getColor(requireContext(), R.color.ba_text_primary))
            setHintTextColor(ContextCompat.getColor(requireContext(), R.color.ba_text_tertiary))
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Custom Private DNS Hostname")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                val sanitized = ShizukuManager.sanitizeHostname(input.text?.toString().orEmpty())
                if (sanitized.isBlank()) {
                    Toast.makeText(requireContext(), "Enter a valid hostname (no https://)", Toast.LENGTH_SHORT).show()
                } else {
                    applyNewShizukuDotHost(sanitized)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun applyNewShizukuDotHost(host: String) {
        app.configStore.update { it.copy(shizukuDotHost = host) }
        val rt = RuntimeState.current
        if (rt.vpnStatus == VpnStatus.ACTIVE && rt.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
            viewLifecycleOwner.lifecycleScope.launch {
                app.shizukuManager.enableVpnFreePrivateDns(host)
            }
        }
    }

    private fun showUpstreamSelectorDialog() {
        val presets = UpstreamPresets.ALL
        val labels = presets.map { it.name }.toTypedArray() + "Custom Resolver (DoH / DoT / UDP)…"
        val currentId = app.configStore.current.upstreamId
        val selectedIdx = if (currentId == UpstreamPresets.CUSTOM_ID) {
            presets.size
        } else {
            presets.indexOfFirst { it.id == currentId }.coerceAtLeast(0)
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Upstream DNS Resolver")
            .setSingleChoiceItems(labels, selectedIdx) { dialog, which ->
                dialog.dismiss()
                if (which == presets.size) {
                    showCustomDnsDialog()
                } else {
                    val chosen = presets[which]
                    app.configStore.update { it.copy(upstreamId = chosen.id) }
                    app.dnsCache.clear()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showCustomDnsDialog() {
        val cfg = app.configStore.current
        val dlgBinding = DialogCustomDnsBinding.inflate(layoutInflater)
        when (cfg.customUpstreamProtocol) {
            DnsProtocol.DOH -> dlgBinding.rbProtoDoh.isChecked = true
            DnsProtocol.DOT -> dlgBinding.rbProtoDot.isChecked = true
            DnsProtocol.UDP -> dlgBinding.rbProtoUdp.isChecked = true
        }
        dlgBinding.etCustomDnsEndpoint.setText(cfg.customUpstreamEndpoint)
        dlgBinding.etCustomDnsHost.setText(cfg.customUpstreamHost)
        dlgBinding.etCustomDnsPort.setText(cfg.customUpstreamPort.toString())

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Custom Upstream DNS")
            .setView(dlgBinding.root)
            .setPositiveButton("Save") { _, _ ->
                val proto = when (dlgBinding.rgCustomProtocol.checkedRadioButtonId) {
                    R.id.rbProtoDot -> DnsProtocol.DOT
                    R.id.rbProtoUdp -> DnsProtocol.UDP
                    else -> DnsProtocol.DOH
                }
                val endpoint = dlgBinding.etCustomDnsEndpoint.text?.toString()?.trim().orEmpty()
                val host = dlgBinding.etCustomDnsHost.text?.toString()?.trim().orEmpty()
                val defaultPort = if (proto == DnsProtocol.DOT) 853 else 53
                val port = dlgBinding.etCustomDnsPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort

                if (endpoint.isBlank()) {
                    Toast.makeText(requireContext(), "Endpoint cannot be empty", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                if (proto == DnsProtocol.DOH && !endpoint.startsWith("https://")) {
                    Toast.makeText(requireContext(), "DoH URL must start with https://", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }

                app.configStore.update {
                    it.copy(
                        upstreamId = UpstreamPresets.CUSTOM_ID,
                        customUpstreamProtocol = proto,
                        customUpstreamEndpoint = endpoint,
                        customUpstreamHost = host,
                        customUpstreamPort = port
                    )
                }
                app.dnsCache.clear()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showBlockModeDialog() {
        val options = arrayOf(
            "0.0.0.0 / :: (Zero IP — instant, avoids retry loops)",
            "NXDOMAIN (Domain does not exist + SOA)"
        )
        val currentIdx = if (app.configStore.current.blockMode == BlockMode.ZERO_IP) 0 else 1
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Blocked Response Mode")
            .setSingleChoiceItems(options, currentIdx) { dialog, which ->
                dialog.dismiss()
                val mode = if (which == 0) BlockMode.ZERO_IP else BlockMode.NXDOMAIN
                app.configStore.update { it.copy(blockMode = mode) }
                app.dnsCache.clear()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun requestNativeBatteryExemption() {
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${requireContext().packageName}")
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                try {
                    startActivity(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.parse("package:${requireContext().packageName}")
                        }
                    )
                } catch (_: Exception) {
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        app.shizukuManager.refreshStatusSync()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
