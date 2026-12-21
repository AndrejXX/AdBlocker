package com.nullshield.dns.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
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
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.CustomDnsProfile
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.databinding.DialogCustomDnsBinding
import com.nullshield.dns.databinding.DialogThemePickerBinding
import com.nullshield.dns.databinding.DialogTrustedWifiBinding
import com.nullshield.dns.databinding.FragmentSettingsBinding
import com.nullshield.dns.databinding.ItemThemeOptionBinding
import com.nullshield.dns.engine.DnsCodec
import com.nullshield.dns.engine.DnsUpstreamResolver
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeGroup
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.ui.widget.PowerButtonStyle
import com.nullshield.dns.update.UpdateChecker
import com.nullshield.dns.vpn.AutomationReceiver
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import com.nullshield.dns.vpn.VpnWatchdogScheduler
import com.nullshield.dns.widget.NullShieldWidgetProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class SettingsFragment : Fragment() {

    private var _binding: FragmentSettingsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var suppressUiListeners = false
    private var lastThemeId: String = ""
    private val detectedOemBrand: OemBrand = OemSetupHelper.detectBrand()
    private var selectedOemBrand: OemBrand = detectedOemBrand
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

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            app.configStore.update { it.copy(showNotificationStatus = true) }
            NullShieldVpnService.refreshNotification(requireContext())
            Toast.makeText(requireContext(), "Status notification enabled", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(requireContext(), "Notification permission denied — enable it in Android Settings if needed", Toast.LENGTH_LONG).show()
        }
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

        setupHelpButtons()
        setupCrashLogButton()
        setupEngineControls()

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val theme = AppThemeCatalog.byId(cfg.themeId)
                        if (theme.id != lastThemeId) {
                            lastThemeId = theme.id
                            ThemeStyler.applyToHierarchy(binding.settingsScrollRoot, theme, applyRootBackground = true)
                        }
                        renderConfig(cfg, theme)
                        renderBatteryStatus(theme)
                        renderOemGuide(cfg, theme)
                        updateUptimeRow(cfg)
                    }
                }
                launch {
                    while (isActive) {
                        updateUptimeRow(app.configStore.current)
                        delay(1000L)
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.byId(cfg.themeId)
        renderBatteryStatus(theme)
        renderOemGuide(cfg, theme)
        updateUptimeRow(cfg)
    }

    private fun setupHelpButtons() {
        val ctx = { requireContext() }
        binding.helpAppTheme.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.APP_THEME_TITLE, HelpDialog.APP_THEME_MSG) }
        binding.helpPowerButtonStyle.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.POWER_BUTTON_STYLE_TITLE, HelpDialog.POWER_BUTTON_STYLE_MSG) }
        binding.helpHomeCards.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.HOME_CARDS_TITLE, HelpDialog.HOME_CARDS_MSG) }
        binding.helpAlwaysOn.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.ALWAYS_ON_TITLE, HelpDialog.ALWAYS_ON_MSG) }
        binding.helpAutoBoot.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTO_BOOT_TITLE, HelpDialog.AUTO_BOOT_MSG) }
        binding.helpSystemAlwaysOnVpn.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.SYSTEM_ALWAYS_ON_VPN_TITLE, HelpDialog.SYSTEM_ALWAYS_ON_VPN_MSG) }
        binding.helpOemAutostart.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.OEM_AUTOSTART_TITLE, HelpDialog.OEM_AUTOSTART_MSG) }
        binding.helpOemGuide.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.OEM_GUIDE_TITLE, HelpDialog.OEM_GUIDE_MSG) }
        binding.helpBatteryOpt.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.BATTERY_OPT_TITLE, HelpDialog.BATTERY_OPT_MSG) }
        binding.helpStatusNotif.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.STATUS_NOTIF_TITLE, HelpDialog.STATUS_NOTIF_MSG) }
        binding.helpPrimaryDns.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.PRIMARY_DNS_TITLE, HelpDialog.PRIMARY_DNS_MSG) }
        binding.helpFallbackDns.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.FALLBACK_DNS_TITLE, HelpDialog.FALLBACK_DNS_MSG) }
        binding.helpBlockMode.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.BLOCK_MODE_TITLE, HelpDialog.BLOCK_MODE_MSG) }
        binding.helpAppControl.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.APP_CONTROL_TITLE, HelpDialog.APP_CONTROL_MSG) }
        binding.helpTrustedWifi.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.TRUSTED_WIFI_TITLE, HelpDialog.TRUSTED_WIFI_MSG) }
        binding.helpSwrCache.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.SWR_CACHE_TITLE, HelpDialog.SWR_CACHE_MSG) }
        binding.helpBlockHttpsSvcb.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.HTTPS_SVCB_TITLE, HelpDialog.HTTPS_SVCB_MSG) }
        binding.helpCnameCloaking.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CNAME_CLOAKING_TITLE, HelpDialog.CNAME_CLOAKING_MSG) }
        binding.helpAntiDohBypass.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.ANTI_DOH_TITLE, HelpDialog.ANTI_DOH_MSG) }
        binding.helpIpv6.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.IPV6_TITLE, HelpDialog.IPV6_MSG) }
        binding.helpAutoCaptive.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CAPTIVE_PORTAL_TITLE, HelpDialog.CAPTIVE_PORTAL_MSG) }
        binding.helpAppLock.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.APP_LOCK_TITLE, HelpDialog.APP_LOCK_MSG) }
        binding.helpSelfTest.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.SELF_TEST_TITLE, HelpDialog.SELF_TEST_MSG) }
        binding.helpRuleTester.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.RULE_TESTER_TITLE, HelpDialog.RULE_TESTER_MSG) }
        binding.helpClearCache.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CLEAR_CACHE_TITLE, HelpDialog.CLEAR_CACHE_MSG) }
        binding.helpResetStats.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.RESET_STATS_TITLE, HelpDialog.RESET_STATS_MSG) }
        binding.helpCheckUpdates.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CHECK_UPDATES_TITLE, HelpDialog.CHECK_UPDATES_MSG) }
        binding.helpAutomation.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTOMATION_TITLE, HelpDialog.AUTOMATION_MSG) }
        binding.helpBackup.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.BACKUP_TITLE, HelpDialog.BACKUP_MSG) }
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

    private fun setupEngineControls() {
        binding.rowAppTheme.setOnClickListener { showThemePickerDialog() }
        binding.rowPowerButtonStyle.setOnClickListener {
            val cfg = app.configStore.current
            PowerButtonPickerDialog.show(
                context = requireContext(),
                theme = AppThemeCatalog.byId(cfg.themeId),
                currentStyleId = cfg.powerButtonStyleId
            ) { style ->
                app.configStore.update { cur -> cur.copy(powerButtonStyleId = style.id) }
            }
        }
        binding.rowCustomizeHome.setOnClickListener { showCustomizeHomeDialog() }
        binding.rowSystemAlwaysOnVpn.setOnClickListener { OemSetupHelper.openVpnShortcut(requireContext()) }
        binding.rowOemAutostart.setOnClickListener { OemSetupHelper.openAutostartShortcut(requireContext()) }
        binding.btnSwitchOemBrand.setOnClickListener { showOemBrandPickerDialog() }
        binding.btnOemShortcutBattery.setOnClickListener { OemSetupHelper.openBatteryShortcut(requireContext()) }
        binding.btnOemShortcutVpn.setOnClickListener { OemSetupHelper.openVpnShortcut(requireContext()) }
        binding.btnOemShortcutAutostart.setOnClickListener { OemSetupHelper.openAutostartShortcut(requireContext()) }
        binding.btnOemShortcutPrivateDns.setOnClickListener { OemSetupHelper.openPrivateDnsShortcut(requireContext()) }
        binding.rowBatteryOptimization.setOnClickListener { requestNativeBatteryExemption() }

        binding.switchAlwaysOn.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(alwaysOnEnabled = isChecked) }
            if (isChecked) {
                VpnWatchdogScheduler.ensureScheduled(requireContext())
            }
            NullShieldVpnService.refreshNotification(requireContext())
        }

        binding.switchAutoBoot.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoStartOnBoot = isChecked) }
        }

        binding.switchShowNotifStatus.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            if (isChecked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val granted = ContextCompat.checkSelfPermission(
                    requireContext(),
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
                if (!granted) {
                    app.configStore.update { it.copy(showNotificationStatus = true) }
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    return@setOnCheckedChangeListener
                }
            }
            app.configStore.update { it.copy(showNotificationStatus = isChecked) }
            NullShieldVpnService.refreshNotification(requireContext())
        }

        binding.rowUpstreamDns.setOnClickListener { showUpstreamSelectorDialog() }
        binding.rowFallbackDns.setOnClickListener { showFallbackSelectorDialog() }
        binding.rowBlockMode.setOnClickListener { showBlockModeDialog() }
        binding.rowBypassedApps.setOnClickListener {
            (activity as? MainActivity)?.navigateToRulesApps()
        }
        binding.rowTrustedWifi.setOnClickListener { showTrustedWifiDialog() }
        binding.rowSelfTest.setOnClickListener { runSelfTest() }
        binding.rowDomainTester.setOnClickListener { DomainTesterDialog.show(requireContext(), app) }

        binding.rowClearCache.setOnClickListener {
            app.dnsCache.clear()
            Toast.makeText(requireContext(), "Local DNS cache cleared", Toast.LENGTH_SHORT).show()
        }

        binding.rowResetStats.setOnClickListener {
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("Reset Statistics")
                .setMessage("Clear today's counters, 7-day history, 24h chart, and top domains/apps?")
                .setPositiveButton("Reset") { _, _ ->
                    app.activityLog.resetStats()
                    NullShieldWidgetProvider.refreshAll(requireContext())
                    Toast.makeText(requireContext(), "Statistics reset", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.rowCheckUpdates.setOnClickListener { checkForUpdates() }
        binding.rowCheckUpdates.setOnLongClickListener {
            showEditUpdateRepoDialog()
            true
        }

        binding.rowAutomationIntents.setOnClickListener { showAutomationIntentsDialog() }

        binding.switchSwrCache.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(swrCacheEnabled = isChecked) }
        }

        binding.switchBlockHttpsSvcb.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(blockHttpsSvcb = isChecked) }
        }

        binding.switchCnameCloaking.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(cnameCloakingEnabled = isChecked) }
        }

        binding.switchAntiDohBypass.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(antiDohBypassEnabled = isChecked) }
        }

        binding.switchIpv6.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(ipv6Enabled = isChecked) }
            NullShieldVpnService.reload(requireContext())
        }

        binding.switchAutoCaptive.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoPauseCaptivePortal = isChecked) }
        }

        binding.switchAppLock.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            if (isChecked && !AppLockHelper.isDeviceSecure(requireContext())) {
                suppressUiListeners = true
                binding.switchAppLock.isChecked = false
                suppressUiListeners = false
                Toast.makeText(
                    requireContext(),
                    "Set a screen lock (PIN, pattern, or fingerprint) in Android Settings first",
                    Toast.LENGTH_LONG
                ).show()
                return@setOnCheckedChangeListener
            }
            app.configStore.update { it.copy(appLockEnabled = isChecked) }
            if (isChecked) {
                (activity as? MainActivity)?.markAppLockAuthenticated()
            }
        }

        binding.btnExportJson.setOnClickListener {
            exportJsonLauncher.launch("nullshield-backup-v${BuildConfig.VERSION_NAME}.json")
        }

        binding.btnImportJson.setOnClickListener {
            importJsonLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
        }
    }

    private fun renderConfig(cfg: AppConfig, theme: AppThemeSpec) {
        suppressUiListeners = true

        binding.tvCurrentThemeName.text = "${theme.name} · ${theme.group.name}"
        binding.tvCurrentThemeName.setTextColor(theme.accent)
        styleDot(binding.previewThemeBg, theme.bg, theme.outline)
        styleDot(binding.previewThemeSurface, theme.surface, theme.outline)
        styleDot(binding.previewThemeAccent, theme.accent, theme.outline)
        val btnStyle = PowerButtonStyle.byId(cfg.powerButtonStyleId)
        binding.tvCurrentButtonStyleName.text = btnStyle.displayName
        binding.tvCurrentButtonStyleName.setTextColor(theme.accent)
        binding.previewPowerButtonStyle.configure(theme, theme.accent, true, btnStyle.id)

        val visibleCount = listOf(
            cfg.showHomeBlockRate,
            cfg.showHomeChart24h,
            cfg.showHomeActiveDns,
            cfg.showHomeTopInsights,
            cfg.showHomeRecentBlocked
        ).count { it }
        binding.tvHomeCardsSummary.text = "$visibleCount / 5 cards visible on Home"

        binding.switchAlwaysOn.isChecked = cfg.alwaysOnEnabled
        binding.switchAutoBoot.isChecked = cfg.autoStartOnBoot
        binding.switchShowNotifStatus.isChecked = cfg.showNotificationStatus
        binding.switchSwrCache.isChecked = cfg.swrCacheEnabled
        binding.switchBlockHttpsSvcb.isChecked = cfg.blockHttpsSvcb
        binding.switchCnameCloaking.isChecked = cfg.cnameCloakingEnabled
        binding.switchAntiDohBypass.isChecked = cfg.antiDohBypassEnabled
        binding.switchIpv6.isChecked = cfg.ipv6Enabled
        binding.switchAutoCaptive.isChecked = cfg.autoPauseCaptivePortal
        binding.switchAppLock.isChecked = cfg.appLockEnabled

        binding.tvBypassedAppsSummary.text =
            "${cfg.lightPackages.size} light · ${cfg.excludedPackages.size} bypassed · ${cfg.blockedPackages.size} blocked"

        binding.tvTrustedWifiSummary.text = if (cfg.trustedWifiEnabled) {
            "Enabled · ${cfg.trustedWifiSsids.size} trusted Wi-Fi network(s)"
        } else {
            "Off · Auto-pause on selected Wi-Fi SSIDs"
        }

        binding.tvUpdateRepoSubtitle.text = "GitHub Releases · ${cfg.updateRepo}"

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

    private fun updateUptimeRow(cfg: AppConfig) {
        val b = _binding ?: return
        val rt = RuntimeState.current
        val uptimeStr = if (rt.vpnStatus == VpnStatus.ACTIVE && cfg.sessionStartedAtMs > 0L) {
            val sec = ((System.currentTimeMillis() - cfg.sessionStartedAtMs) / 1000L).coerceAtLeast(0L)
            val d = sec / 86400L
            val h = (sec % 86400L) / 3600L
            val m = (sec % 3600L) / 60L
            val s = sec % 60L
            if (d > 0L) String.format(Locale.US, "%dd %02d:%02d:%02d", d, h, m, s)
            else String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
        } else {
            "Off"
        }
        b.tvUptimeAndRecoveries.text = "Uptime: $uptimeStr · Auto-recoveries: ${cfg.autoRecoveryCount}"
    }

    private fun styleDot(view: View, fillColor: Int, strokeColor: Int) {
        val dp = resources.displayMetrics.density
        view.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(fillColor)
            setStroke((1f * dp).toInt().coerceAtLeast(1), strokeColor)
        }
    }

    private fun showThemePickerDialog() {
        val ctx = requireContext()
        val currentId = app.configStore.current.themeId
        val activeSpec = AppThemeCatalog.byId(currentId)
        val dlgBinding = DialogThemePickerBinding.inflate(layoutInflater)

        var selectedGroup = activeSpec.group
        when (selectedGroup) {
            ThemeGroup.WHITE -> dlgBinding.chipThemeWhite.isChecked = true
            ThemeGroup.GRAY -> dlgBinding.chipThemeGray.isChecked = true
            ThemeGroup.DARK -> dlgBinding.chipThemeDark.isChecked = true
        }

        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Choose Theme (30 Styles)")
            .setView(dlgBinding.root)
            .setNegativeButton("Close", null)
            .create()

        fun populateList(group: ThemeGroup) {
            dlgBinding.containerThemeOptions.removeAllViews()
            val items = AppThemeCatalog.byGroup(group)
            val inflater = LayoutInflater.from(ctx)
            val curId = app.configStore.current.themeId

            for (spec in items) {
                val row = ItemThemeOptionBinding.inflate(inflater, dlgBinding.containerThemeOptions, false)
                val isSelected = spec.id == curId

                val dp = resources.displayMetrics.density
                row.root.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = spec.cardCornerDp.coerceIn(6f, 16f) * dp
                    setColor(spec.bg)
                    setStroke(((if (isSelected) 2f else 1f) * dp).toInt().coerceAtLeast(1), if (isSelected) spec.accent else spec.outline)
                }

                styleDot(row.swatchBg, spec.bg, spec.outline)
                styleDot(row.swatchSurface, spec.surface, spec.outline)
                styleDot(row.swatchAccent, spec.accent, spec.outline)

                row.tvThemeItemName.text = spec.name
                row.tvThemeItemName.setTextColor(spec.textPrimary)
                row.tvThemeItemSub.text = spec.subtitle
                row.tvThemeItemSub.setTextColor(spec.textSecondary)

                if (isSelected) {
                    row.tvThemeActiveTag.visibility = View.VISIBLE
                    row.tvThemeActiveTag.background = ThemeStyler.pillDrawable(ctx, spec, spec.accentContainer, spec.accent)
                    row.tvThemeActiveTag.setTextColor(spec.accent)
                } else {
                    row.tvThemeActiveTag.visibility = View.GONE
                }

                row.root.setOnClickListener {
                    app.configStore.update { it.copy(themeId = spec.id) }
                    NullShieldWidgetProvider.refreshAll(ctx)
                    dialog.dismiss()
                }
                dlgBinding.containerThemeOptions.addView(row.root)
            }
        }

        dlgBinding.chipGroupThemeCategory.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedGroup = when (checkedIds.firstOrNull()) {
                R.id.chipThemeWhite -> ThemeGroup.WHITE
                R.id.chipThemeGray -> ThemeGroup.GRAY
                else -> ThemeGroup.DARK
            }
            populateList(selectedGroup)
        }

        populateList(selectedGroup)
        dialog.show()
    }

    private fun renderOemGuide(cfg: AppConfig, theme: AppThemeSpec) {
        val ctx = context ?: return
        val b = _binding ?: return
        val info = OemSetupHelper.buildGuide(selectedOemBrand, isDetectedDevice = (selectedOemBrand == detectedOemBrand))
        b.tvOemGuideTitle.text = "Device Setup · ${info.detectedLabel}"
        b.tvOemDeviceMeta.text = info.osVersionLabel
        b.tvOemDeviceMeta.setTextColor(theme.accent)
        b.tvOemSteps.text = info.stepsText

        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val battOk = pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true || cfg.batteryBannerDismissed
        val dnsWarn = RuntimeState.current.privateDnsActive
        val battStr = if (battOk) "Battery: OK" else "Battery: SET"
        val dnsStr = if (dnsWarn) "Private DNS: WARN" else "Private DNS: OK"
        val aoStr = if (cfg.alwaysOnEnabled) "Always-On: ON" else "Always-On: OFF"
        b.tvOemChecklistStatus.text = "$battStr · $dnsStr · $aoStr"

        b.btnOemShortcutAutostart.visibility = if (info.hasOemAutostart) View.VISIBLE else View.GONE
    }

    private fun showOemBrandPickerDialog() {
        val brands = OemBrand.values()
        val labels = brands.map { brand ->
            if (brand == detectedOemBrand) "${brand.displayName} (This device)" else brand.displayName
        }.toTypedArray()
        val currentIdx = brands.indexOf(selectedOemBrand).coerceAtLeast(0)
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Preview Brand Setup Guide")
            .setSingleChoiceItems(labels, currentIdx) { dialog, which ->
                dialog.dismiss()
                selectedOemBrand = brands[which]
                val cfg = app.configStore.current
                renderOemGuide(cfg, AppThemeCatalog.byId(cfg.themeId))
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showCustomizeHomeDialog() {
        val cfg = app.configStore.current
        val labels = arrayOf(
            "Block Rate & Data Saved Card",
            "24h / 7d DNS Activity Chart",
            "Active DNS Card",
            "Top Insights (Domains / Apps)",
            "Recent Blocked Card"
        )
        val checked = booleanArrayOf(
            cfg.showHomeBlockRate,
            cfg.showHomeChart24h,
            cfg.showHomeActiveDns,
            cfg.showHomeTopInsights,
            cfg.showHomeRecentBlocked
        )
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Customize Home Cards")
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
            .setPositiveButton("Save") { _, _ ->
                app.configStore.update {
                    it.copy(
                        showHomeBlockRate = checked[0],
                        showHomeChart24h = checked[1],
                        showHomeActiveDns = checked[2],
                        showHomeTopInsights = checked[3],
                        showHomeRecentBlocked = checked[4]
                    )
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun checkForUpdates() {
        val ctx = requireContext()
        val repo = app.configStore.current.updateRepo
        Toast.makeText(ctx, "Checking GitHub Releases ($repo)…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(repo)
            if (!isAdded) return@launch
            res.onSuccess { rel ->
                val title = if (rel.isNewer) "Update Available: ${rel.tagName}" else "Up to Date (${BuildConfig.VERSION_NAME})"
                val body = buildString {
                    appendLine("Installed: v${BuildConfig.VERSION_NAME} (b${BuildConfig.VERSION_CODE})")
                    appendLine("Latest Release: ${rel.tagName}")
                    if (rel.notes.isNotBlank()) {
                        appendLine()
                        append(rel.notes.take(600))
                    }
                }
                val builder = MaterialAlertDialogBuilder(requireContext())
                    .setTitle(title)
                    .setMessage(body)
                    .setNegativeButton("Close", null)
                    .setNeutralButton("Open GitHub") { _, _ ->
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(rel.htmlUrl)))
                        } catch (_: Exception) {
                        }
                    }

                val apkUrl = rel.apkDownloadUrl
                if (apkUrl != null) {
                    val btnLabel = if (rel.isNewer) "Download & Install" else "Reinstall APK"
                    builder.setPositiveButton(btnLabel) { _, _ ->
                        downloadAndInstallApk(apkUrl)
                    }
                }
                builder.show()
            }.onFailure { err ->
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle("Update Check")
                    .setMessage(
                        "${err.message ?: "Unable to reach GitHub"}\n\n" +
                            "Tip: Long-press 'Check for Updates' to edit the repository slug (currently $repo)."
                    )
                    .setPositiveButton("Open Repo") { _, _ ->
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/$repo/releases")))
                        } catch (_: Exception) {
                        }
                    }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }

    private fun downloadAndInstallApk(apkUrl: String) {
        val ctx = requireContext()
        Toast.makeText(ctx, "Downloading APK update…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.downloadAndPrepareApk(ctx, apkUrl)
            if (!isAdded) return@launch
            res.onSuccess { apkFile ->
                try {
                    startActivity(UpdateChecker.buildInstallIntent(requireContext(), apkFile))
                } catch (e: Exception) {
                    Toast.makeText(requireContext(), "Install launch failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }.onFailure { err ->
                Toast.makeText(requireContext(), "Download failed: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun showEditUpdateRepoDialog() {
        val input = EditText(requireContext()).apply {
            setText(app.configStore.current.updateRepo)
            hint = "owner/repo"
            setPadding(48, 32, 48, 32)
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("GitHub Releases Repository")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                val v = input.text?.toString()?.trim().orEmpty()
                if (v.contains('/')) {
                    app.configStore.update { it.copy(updateRepo = v) }
                } else {
                    Toast.makeText(requireContext(), "Format must be owner/repo", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showAutomationIntentsDialog() {
        val actions = buildString {
            appendLine("Package: ${requireContext().packageName}")
            appendLine("Receiver: ${AutomationReceiver::class.java.name}")
            appendLine()
            appendLine("Broadcast Actions:")
            appendLine("• ${AutomationReceiver.ACTION_CONTROL_START}")
            appendLine("• ${AutomationReceiver.ACTION_CONTROL_STOP}")
            appendLine("• ${AutomationReceiver.ACTION_CONTROL_TOGGLE}")
            appendLine("• ${AutomationReceiver.ACTION_CONTROL_PAUSE}")
            appendLine("   Extra (Int): minutes = 15")
            append("• ${AutomationReceiver.ACTION_CONTROL_RESUME}")
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Tasker / MacroDroid Intents")
            .setMessage(actions)
            .setPositiveButton("Copy Actions") { _, _ ->
                val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("NullShield Intents", actions))
                Toast.makeText(requireContext(), "Automation intents copied", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showTrustedWifiDialog() {
        val ctx = requireContext()
        val dlg = DialogTrustedWifiBinding.inflate(layoutInflater)
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.byId(cfg.themeId)
        dlg.switchTrustedWifiEnabled.isChecked = cfg.trustedWifiEnabled
        ThemeStyler.styleSwitch(dlg.switchTrustedWifiEnabled, theme)

        fun rebuildSsidRows() {
            dlg.containerTrustedSsids.removeAllViews()
            val ssids = app.configStore.current.trustedWifiSsids.sorted()
            if (ssids.isEmpty()) {
                val tv = TextView(ctx).apply {
                    text = "No trusted Wi-Fi networks added yet."
                    setTextColor(theme.textTertiary)
                    textSize = 12f
                }
                dlg.containerTrustedSsids.addView(tv)
                return
            }
            val dp = resources.displayMetrics.density
            for (ssid in ssids) {
                val chip = TextView(ctx).apply {
                    text = "$ssid   ×"
                    background = ThemeStyler.pillDrawable(ctx, theme)
                    setTextColor(theme.textPrimary)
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
                    appendLine("Always-On Auto-Recovery: ${if (cfg.alwaysOnEnabled) "ON (${cfg.autoRecoveryCount} recoveries)" else "OFF"}")
                    appendLine("Private DNS Conflict: ${if (rt.privateDnsActive) "WARNING (Active)" else "OK (Off)"}")
                    appendLine("SWR Cache: ${if (cfg.swrCacheEnabled) "Enabled (${app.dnsCache.size()} live)" else "Disabled"}")
                    appendLine("Block HTTPS/SVCB: ${if (cfg.blockHttpsSvcb) "Enabled" else "Disabled"}")
                    appendLine("CNAME Cloaking: ${if (cfg.cnameCloakingEnabled) "Enabled" else "Disabled"}")
                    appendLine("Anti-DoH Bypass: ${if (cfg.antiDohBypassEnabled) "Enabled" else "Disabled"}")
                    appendLine("IPv6 Filtering: ${if (cfg.ipv6Enabled) "Enabled" else "Disabled"}")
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

    private fun renderBatteryStatus(theme: AppThemeSpec) {
        val ctx = context ?: return
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val unrestricted = pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true
        val confirmed = app.configStore.current.batteryBannerDismissed
        when {
            unrestricted -> {
                binding.tvBatteryStatusDesc.text = "Unrestricted · Exempted from Android Doze"
                binding.tvBatteryStatusBadge.text = "ACTIVE"
                binding.tvBatteryStatusBadge.setTextColor(theme.accent)
            }
            confirmed -> {
                binding.tvBatteryStatusDesc.text = "Confirmed (OEM No restrictions) · Tap to open settings"
                binding.tvBatteryStatusBadge.text = "OK"
                binding.tvBatteryStatusBadge.setTextColor(theme.accent)
            }
            else -> {
                binding.tvBatteryStatusDesc.text = "Tap to set Unrestricted in Android settings"
                binding.tvBatteryStatusBadge.text = "SET"
                binding.tvBatteryStatusBadge.setTextColor(theme.textPrimary)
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
        val cfg = app.configStore.current
        val available = UpstreamPresets.allAvailable(cfg)
        val labels = available.map { it.name }.toMutableList()
        val addIdx = labels.size
        labels.add("+ Add Custom DNS Profile…")
        val manageIdx = if (cfg.customDnsProfiles.isNotEmpty()) {
            labels.add("Manage Saved Custom Profiles (${cfg.customDnsProfiles.size})…")
            labels.size - 1
        } else {
            -1
        }

        val currentId = cfg.upstreamId
        val selectedIdx = available.indexOfFirst { it.id == currentId }.coerceAtLeast(0)

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Primary Upstream DNS")
            .setSingleChoiceItems(labels.toTypedArray(), selectedIdx) { dialog, which ->
                dialog.dismiss()
                when (which) {
                    addIdx -> showCustomDnsDialog(existing = null)
                    manageIdx -> showManageCustomProfilesDialog()
                    else -> {
                        val chosen = available[which]
                        app.configStore.update { it.copy(upstreamId = chosen.id) }
                        app.dnsCache.clear()
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showManageCustomProfilesDialog() {
        val profiles = app.configStore.current.customDnsProfiles
        if (profiles.isEmpty()) return
        val names = profiles.map { "${it.name} (${it.protocol.name}: ${it.endpoint})" }.toTypedArray()
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Saved Custom DNS Profiles")
            .setItems(names) { _, which ->
                val prof = profiles[which]
                val actions = arrayOf("Edit profile", "Delete profile")
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle(prof.name)
                    .setItems(actions) { _, act ->
                        if (act == 0) {
                            showCustomDnsDialog(existing = prof)
                        } else {
                            app.configStore.removeCustomDnsProfile(prof.id)
                            Toast.makeText(requireContext(), "Deleted ${prof.name}", Toast.LENGTH_SHORT).show()
                        }
                    }
                    .show()
            }
            .setPositiveButton("Add New") { _, _ -> showCustomDnsDialog(existing = null) }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showFallbackSelectorDialog() {
        val cfg = app.configStore.current
        val available = UpstreamPresets.allAvailable(cfg)
        val labels = arrayOf("Disabled (no fallback)") + available.map { it.name }.toTypedArray()
        val currentId = cfg.fallbackUpstreamId
        val selectedIdx = if (currentId == UpstreamPresets.NONE_ID || currentId.isBlank()) {
            0
        } else {
            val idx = available.indexOfFirst { it.id == currentId }
            if (idx >= 0) idx + 1 else 0
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Fallback DNS Resolver")
            .setSingleChoiceItems(labels, selectedIdx) { dialog, which ->
                dialog.dismiss()
                val nextId = if (which == 0) UpstreamPresets.NONE_ID else available[which - 1].id
                app.configStore.update { it.copy(fallbackUpstreamId = nextId) }
                app.dnsCache.clear()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showCustomDnsDialog(existing: CustomDnsProfile?) {
        val dlgBinding = DialogCustomDnsBinding.inflate(layoutInflater)
        if (existing != null) {
            dlgBinding.etCustomDnsName.setText(existing.name)
            when (existing.protocol) {
                DnsProtocol.DOH -> dlgBinding.rbProtoDoh.isChecked = true
                DnsProtocol.DOT -> dlgBinding.rbProtoDot.isChecked = true
                DnsProtocol.UDP -> dlgBinding.rbProtoUdp.isChecked = true
            }
            dlgBinding.etCustomDnsEndpoint.setText(existing.endpoint)
            dlgBinding.etCustomDnsHost.setText(existing.tlsHost)
            dlgBinding.etCustomDnsPort.setText(existing.port.toString())
        } else {
            dlgBinding.rbProtoDoh.isChecked = true
            dlgBinding.etCustomDnsPort.setText("853")
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle(if (existing != null) "Edit Custom DNS Profile" else "Add Custom DNS Profile")
            .setView(dlgBinding.root)
            .setPositiveButton("Save") { _, _ ->
                val name = dlgBinding.etCustomDnsName.text?.toString()?.trim().orEmpty()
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

                app.configStore.addOrUpdateCustomDnsProfile(
                    existingId = existing?.id,
                    name = name,
                    protocol = proto,
                    endpoint = endpoint,
                    tlsHost = host,
                    port = port,
                    selectAsPrimary = true
                )
                app.dnsCache.clear()
                Toast.makeText(requireContext(), "Saved custom DNS profile", Toast.LENGTH_SHORT).show()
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
        _binding?.previewPowerButtonStyle?.stopAnim()
        lastThemeId = ""
        super.onDestroyView()
        _binding = null
    }
}
