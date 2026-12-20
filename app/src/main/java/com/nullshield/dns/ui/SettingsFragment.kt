package com.nullshield.dns.ui

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationManagerCompat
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
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.databinding.DialogCustomDnsBinding
import com.nullshield.dns.databinding.DialogTrustedWifiBinding
import com.nullshield.dns.databinding.FragmentSettingsBinding
import com.nullshield.dns.engine.DnsCodec
import com.nullshield.dns.engine.DnsUpstreamResolver
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import com.nullshield.dns.widget.NullShieldWidgetProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class SettingsFragment : Fragment() {

    private var _binding: FragmentSettingsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var suppressUiListeners = false
    private var pendingWifiDetectAction: (() -> Unit)? = null

    private val locationPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            pendingWifiDetectAction?.invoke()
        } else {
            Toast.makeText(requireContext(), "Location permission is needed to auto-detect Wi-Fi SSID (you can still type it manually)", Toast.LENGTH_LONG).show()
        }
        pendingWifiDetectAction = null
    }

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
        setupEngineControls()

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.configStore.config.collect { cfg ->
                    renderConfig(cfg)
                    renderBatteryStatus(cfg.accentColor)
                    renderNotificationStatus(cfg.accentColor)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val accent = app.configStore.current.accentColor
        renderBatteryStatus(accent)
        renderNotificationStatus(accent)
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
                NullShieldWidgetProvider.refreshAll(requireContext())
            }
        }
    }

    private fun setupEngineControls() {
        binding.rowUpstreamDns.setOnClickListener { showUpstreamSelectorDialog() }
        binding.rowFallbackDns.setOnClickListener { showFallbackSelectorDialog() }
        binding.rowBlockMode.setOnClickListener { showBlockModeDialog() }
        binding.rowBatteryOptimization.setOnClickListener { requestNativeBatteryExemption() }
        binding.rowStatusNotification.setOnClickListener { openAppNotificationSettings() }
        binding.rowBypassedApps.setOnClickListener {
            (activity as? MainActivity)?.navigateToRulesApps()
        }
        binding.rowTrustedWifi.setOnClickListener { showTrustedWifiDialog() }
        binding.rowSelfTest.setOnClickListener { runSelfTest() }
        binding.rowDomainTester.setOnClickListener { DomainTesterDialog.show(requireContext(), app) }

        binding.switchCnameCloaking.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(cnameCloakingEnabled = isChecked) }
        }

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

        binding.tvAccentColorName.text = cfg.accentColor.displayName.uppercase(Locale.US)
        binding.tvAccentColorName.setTextColor(cfg.accentColor.primaryHex)
        binding.checkGreen.visibility = if (cfg.accentColor == AccentColor.GREEN) View.VISIBLE else View.GONE
        binding.checkBlue.visibility = if (cfg.accentColor == AccentColor.BLUE) View.VISIBLE else View.GONE
        binding.checkPurple.visibility = if (cfg.accentColor == AccentColor.PURPLE) View.VISIBLE else View.GONE
        binding.checkOrange.visibility = if (cfg.accentColor == AccentColor.ORANGE) View.VISIBLE else View.GONE
        binding.checkPink.visibility = if (cfg.accentColor == AccentColor.PINK) View.VISIBLE else View.GONE
        binding.checkTeal.visibility = if (cfg.accentColor == AccentColor.TEAL) View.VISIBLE else View.GONE
        binding.checkGrey.visibility = if (cfg.accentColor == AccentColor.GREY) View.VISIBLE else View.GONE

        binding.switchCnameCloaking.isChecked = cfg.cnameCloakingEnabled
        binding.switchIpv6.isChecked = cfg.ipv6Enabled
        binding.switchAutoBoot.isChecked = cfg.autoStartOnBoot
        binding.switchAutoCaptive.isChecked = cfg.autoPauseCaptivePortal

        val bypassedCount = cfg.excludedPackages.size
        binding.tvBypassedAppsSummary.text = if (bypassedCount == 1) {
            "1 app bypassing filter"
        } else {
            "$bypassedCount apps bypassing filter"
        }

        binding.tvTrustedWifiSummary.text = if (cfg.trustedWifiEnabled) {
            "Enabled · ${cfg.trustedWifiSsids.size} trusted Wi-Fi network(s)"
        } else {
            "Off · Auto-pause on selected Wi-Fi SSIDs"
        }

        val upstream = UpstreamPresets.resolve(cfg)
        binding.tvCurrentUpstream.text = upstream.name

        val fallback = UpstreamPresets.resolveFallback(cfg)
        binding.tvCurrentFallbackDns.text = fallback?.name ?: "Disabled (primary only)"

        binding.tvCurrentBlockMode.text = if (cfg.blockMode == BlockMode.ZERO_IP) {
            "0.0.0.0 / :: (Zero IP, instant)"
        } else {
            "NXDOMAIN (RFC negative response)"
        }

        suppressUiListeners = false
    }

    private fun showTrustedWifiDialog() {
        val ctx = requireContext()
        val dlg = DialogTrustedWifiBinding.inflate(layoutInflater)
        val cfg = app.configStore.current
        dlg.switchTrustedWifiEnabled.isChecked = cfg.trustedWifiEnabled

        fun rebuildSsidRows() {
            dlg.containerTrustedSsids.removeAllViews()
            val ssids = app.configStore.current.trustedWifiSsids.sorted()
            if (ssids.isEmpty()) {
                val tv = TextView(ctx).apply {
                    text = "No trusted Wi-Fi networks added yet."
                    setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_tertiary))
                    textSize = 12f
                }
                dlg.containerTrustedSsids.addView(tv)
                return
            }
            val dp = resources.displayMetrics.density
            for (ssid in ssids) {
                val chip = TextView(ctx).apply {
                    text = "$ssid   ×"
                    setBackgroundResource(R.drawable.bg_pill_neutral)
                    setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_primary))
                    textSize = 12f
                    setPadding((12 * dp).toInt(), (7 * dp).toInt(), (12 * dp).toInt(), (7 * dp).toInt())
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = (6 * dp).toInt() }
                    setOnClickListener {
                        app.configStore.removeTrustedWifi(ssid)
                        RuntimeState.refreshSystemNetworkFlags(ctx)
                        rebuildSsidRows()
                    }
                }
                dlg.containerTrustedSsids.addView(chip)
            }
        }

        dlg.switchTrustedWifiEnabled.setOnCheckedChangeListener { _, isChecked ->
            app.configStore.update { it.copy(trustedWifiEnabled = isChecked) }
            RuntimeState.refreshSystemNetworkFlags(ctx)
        }

        dlg.btnAddSsid.setOnClickListener {
            val raw = dlg.etTrustedSsid.text?.toString().orEmpty()
            if (app.configStore.addTrustedWifi(raw)) {
                dlg.etTrustedSsid.text?.clear()
                RuntimeState.refreshSystemNetworkFlags(ctx)
                rebuildSsidRows()
            } else {
                Toast.makeText(ctx, "Enter a valid Wi-Fi network name", Toast.LENGTH_SHORT).show()
            }
        }

        dlg.btnUseCurrentWifi.setOnClickListener {
            val fillCurrent = {
                val ssid = RuntimeState.readCurrentWifiSsid(ctx)
                if (ssid.isNotBlank()) {
                    dlg.etTrustedSsid.setText(ssid)
                    Toast.makeText(ctx, "Detected Wi-Fi: $ssid", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(ctx, "Not connected to Wi-Fi or SSID hidden by OS — enter manually", Toast.LENGTH_LONG).show()
                }
            }
            val hasLoc = ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
            if (hasLoc) {
                fillCurrent()
            } else {
                pendingWifiDetectAction = fillCurrent
                locationPermLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
            }
        }

        rebuildSsidRows()

        MaterialAlertDialogBuilder(ctx)
            .setTitle("Trusted Wi-Fi (Auto-pause)")
            .setView(dlg.root)
            .setPositiveButton("Done", null)
            .show()
    }

    private fun runSelfTest() {
        val ctx = requireContext()
        Toast.makeText(ctx, "Running Shield & DNS Self-Test…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val report = withContext(Dispatchers.IO) {
                RuntimeState.refreshSystemNetworkFlags(ctx)
                val rt = RuntimeState.current
                val cfg = app.configStore.current
                val primary = UpstreamPresets.resolve(cfg)
                val fallback = UpstreamPresets.resolveFallback(cfg)
                val resolver = DnsUpstreamResolver()
                val probePacket = DnsCodec.buildSimpleQuery("cloudflare.com", 1)

                val t1 = System.nanoTime()
                val pResp = resolver.resolve(probePacket, primary)
                val pMs = (System.nanoTime() - t1) / 1_000_000L

                var fbLine = "Fallback DNS: Disabled"
                if (fallback != null) {
                    val t2 = System.nanoTime()
                    val fResp = resolver.resolve(probePacket, fallback)
                    val fMs = (System.nanoTime() - t2) / 1_000_000L
                    fbLine = if (fResp != null) {
                        "Fallback DNS (${fallback.shortName}): OK (${fMs} ms)"
                    } else {
                        "Fallback DNS (${fallback.shortName}): FAILED"
                    }
                }
                resolver.close()

                val testBlock = app.domainEngine.evaluate("ad.doubleclick.net")
                val blockOk = testBlock.action == DnsAction.BLOCKED

                buildString {
                    appendLine("VPN Tunnel: ${rt.vpnStatus.name}")
                    appendLine("Private DNS Conflict: ${if (rt.privateDnsActive) "WARNING (Active)" else "OK (Off)"}")
                    appendLine("IPv6 Filtering: ${if (cfg.ipv6Enabled) "Enabled" else "Disabled"}")
                    appendLine("CNAME Cloaking: ${if (cfg.cnameCloakingEnabled) "Enabled" else "Disabled"}")
                    appendLine("Compiled Rules: ${app.domainEngine.compiledRuleCount}")
                    appendLine("Block Test (ad.doubleclick.net): ${if (blockOk) "BLOCKED (${testBlock.reason.name})" else "NOT BLOCKED (sync lists!)"}")
                    appendLine("Primary DNS (${primary.shortName}): ${if (pResp != null) "OK (${pMs} ms)" else "FAILED"}")
                    append(fbLine)
                }
            }

            if (!isAdded) return@launch
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("Shield & DNS Self-Test")
                .setMessage(report)
                .setPositiveButton("OK", null)
                .show()
        }
    }

    private fun renderBatteryStatus(accent: AccentColor) {
        val ctx = context ?: return
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val unrestricted = pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true
        if (unrestricted) {
            binding.tvBatteryStatusDesc.text = "Unrestricted · Exempted from Android Doze"
            binding.tvBatteryStatusBadge.text = "ACTIVE"
            binding.tvBatteryStatusBadge.setTextColor(accent.primaryHex)
        } else {
            binding.tvBatteryStatusDesc.text = "Tap to set Unrestricted in Android settings"
            binding.tvBatteryStatusBadge.text = "SET"
            binding.tvBatteryStatusBadge.setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_primary))
        }
    }

    private fun renderNotificationStatus(accent: AccentColor) {
        val ctx = context ?: return
        val appEnabled = NotificationManagerCompat.from(ctx).areNotificationsEnabled()
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        val ch = nm?.getNotificationChannel(NullShieldApp.CHANNEL_VPN_STATUS)
        val chEnabled = ch == null || ch.importance != NotificationManager.IMPORTANCE_NONE

        if (!appEnabled || !chEnabled) {
            binding.tvNotifStatusDesc.text = "Hidden from status bar & notification shade · VPN stays active"
            binding.tvNotifStatusBadge.text = "HIDDEN"
            binding.tvNotifStatusBadge.setTextColor(accent.primaryHex)
        } else {
            binding.tvNotifStatusDesc.text = "Minimal silent mode · Tap to turn notifications completely OFF"
            binding.tvNotifStatusBadge.text = "HIDE"
            binding.tvNotifStatusBadge.setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_primary))
        }
    }

    private fun openAppNotificationSettings() {
        val ctx = requireContext()
        try {
            val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                        data = Uri.parse("package:${ctx.packageName}")
                    }
                )
            } catch (_: Exception) {
            }
        }
    }

    private fun requestNativeBatteryExemption() {
        val ctx = requireContext()
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        if (pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true) {
            Toast.makeText(ctx, "Battery optimization is already set to Unrestricted", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${ctx.packageName}")
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                try {
                    startActivity(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.parse("package:${ctx.packageName}")
                        }
                    )
                } catch (_: Exception) {
                }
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
            .setTitle("Primary Upstream DNS")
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

    private fun showFallbackSelectorDialog() {
        val presets = UpstreamPresets.ALL
        val labels = arrayOf("Disabled (no fallback)") + presets.map { it.name }.toTypedArray()
        val currentId = app.configStore.current.fallbackUpstreamId
        val selectedIdx = if (currentId == UpstreamPresets.NONE_ID || currentId.isBlank()) {
            0
        } else {
            val idx = presets.indexOfFirst { it.id == currentId }
            if (idx >= 0) idx + 1 else 0
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Fallback DNS Resolver")
            .setSingleChoiceItems(labels, selectedIdx) { dialog, which ->
                dialog.dismiss()
                val nextId = if (which == 0) UpstreamPresets.NONE_ID else presets[which - 1].id
                app.configStore.update { it.copy(fallbackUpstreamId = nextId) }
                app.dnsCache.clear()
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

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
