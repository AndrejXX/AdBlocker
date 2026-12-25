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
import androidx.core.widget.doAfterTextChanged
import androidx.core.graphics.ColorUtils
import android.widget.ScrollView
import android.view.Gravity
import android.graphics.Typeface
import android.graphics.Color
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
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
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.async
import com.nullshield.dns.ui.widget.PowerButtonSpeed
import com.nullshield.dns.ui.widget.PowerButtonIcon
import com.nullshield.dns.data.TldCatalog
import com.nullshield.dns.data.FilterProfile
import java.net.URL
import java.net.HttpURLConnection
import com.nullshield.dns.data.CryptoBackupHelper
import com.nullshield.dns.data.DgaSensitivity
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
import android.text.format.DateUtils
import com.nullshield.dns.data.UpstreamPreset

class SettingsFragment : Fragment() {

    private var _binding: FragmentSettingsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var suppressUiListeners = false
    private var lastThemeId: String = ""
    private var settingsSearchQuery: String = ""
    private var lastSettingsLayoutSig: String = ""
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
                if (CryptoBackupHelper.isEncryptedBackup(content)) {
                    promptDecryptAndImport(content)
                    return@registerForActivityResult
                }
                val res = app.configStore.importJson(content)
                if (res.isSuccess) {
                    SyncScheduler.scheduleDaily(requireContext(), app.configStore.current.syncWifiOnly, app.configStore.current.autoSyncListsEnabled)
                    SyncScheduler.scheduleAppAutoUpdate(requireContext(), app.configStore.current.autoUpdateAppEnabled, app.configStore.current.syncWifiOnly)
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

    private var pendingEncryptPassword: String = ""

    private val exportEncryptedLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        val pw = pendingEncryptPassword
        pendingEncryptPassword = ""
        if (uri == null || pw.isBlank()) return@registerForActivityResult
        try {
            val plain = app.configStore.exportJson()
            val enc = CryptoBackupHelper.encrypt(plain, pw)
            requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                out.write(enc.toByteArray(Charsets.UTF_8))
            }
            Toast.makeText(requireContext(), "Encrypted AES-256 backup exported", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Encrypted export failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private val autoBackupCreateLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            runCatching { requireContext().contentResolver.takePersistableUriPermission(uri, flags) }
            app.configStore.update {
                it.copy(autoBackupEnabled = true, autoBackupUri = uri.toString())
            }
            val ok = app.runAutoBackupNow()
            Toast.makeText(
                requireContext(),
                if (ok) "Auto JSON Backup enabled & saved" else "Auto Backup enabled (write failed)",
                Toast.LENGTH_SHORT
            ).show()
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Auto-backup setup failed: ${e.message}", Toast.LENGTH_LONG).show()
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
                        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (theme.id != lastThemeId) {
                            lastThemeId = theme.id
                            ThemeStyler.applyToHierarchy(binding.settingsScrollRoot, theme, applyRootBackground = true)
            ThemeStyler.attachSearchClearButton(binding.etSearchSettings, theme)
                        }
                        renderConfig(cfg, theme)
                        applySettingsLayout(cfg, theme)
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
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        renderBatteryStatus(theme)
        renderOemGuide(cfg, theme)
        updateUptimeRow(cfg)
    }

    private fun setupHelpButtons() {
        val ctx = { requireContext() }
        binding.helpCustomizeSettings.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CUSTOMIZE_SETTINGS_TITLE, HelpDialog.CUSTOMIZE_SETTINGS_MSG) }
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
        binding.helpAutoUpdateApp.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTO_UPDATE_APP_TITLE, HelpDialog.AUTO_UPDATE_APP_MSG) }
        binding.helpAutoSyncLists.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTO_SYNC_LISTS_TITLE, HelpDialog.AUTO_SYNC_LISTS_MSG) }
        binding.helpAutomation.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTOMATION_TITLE, HelpDialog.AUTOMATION_MSG) }
        binding.helpBackup.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.BACKUP_TITLE, HelpDialog.BACKUP_MSG) }
        binding.helpDnsBenchmark.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.DNS_BENCHMARK_TITLE, HelpDialog.DNS_BENCHMARK_MSG) }
        binding.helpTldBlocker.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.TLD_BLOCKER_TITLE, HelpDialog.TLD_BLOCKER_MSG) }
        binding.helpNetworkAutoProfile.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.NETWORK_PROFILE_TITLE, HelpDialog.NETWORK_PROFILE_MSG) }
        binding.helpAutoBackup.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTO_BACKUP_TITLE, HelpDialog.AUTO_BACKUP_MSG) }
        binding.helpAutoProtect.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.AUTO_PROTECT_TITLE, HelpDialog.AUTO_PROTECT_MSG) }
        binding.helpSplitHorizon.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.SPLIT_HORIZON_TITLE, HelpDialog.SPLIT_HORIZON_MSG) }
        binding.helpDnsLeak.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.DNS_LEAK_TITLE, HelpDialog.DNS_LEAK_MSG) }
        binding.helpConfigProfiles.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.CONFIG_PROFILES_TITLE, HelpDialog.CONFIG_PROFILES_MSG) }
        binding.helpBlockPunycode.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.PUNYCODE_TITLE, HelpDialog.PUNYCODE_MSG) }
        binding.helpBlockNrd.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.NRD_TITLE, HelpDialog.NRD_MSG) }
        binding.helpDnsRebinding.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.REBINDING_TITLE, HelpDialog.REBINDING_MSG) }
        binding.helpBlockAaaa.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.BLOCK_AAAA_TITLE, HelpDialog.BLOCK_AAAA_MSG) }
        binding.helpNotifyNewApps.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.NEW_APP_ALERT_TITLE, HelpDialog.NEW_APP_ALERT_MSG) }
        binding.helpDgaHeuristic.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.DGA_TITLE, HelpDialog.DGA_MSG) }
        binding.helpWatchlistManager.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.WATCHLIST_TITLE, HelpDialog.WATCHLIST_MSG) }
        binding.helpLogCapacityRam.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.LOG_RAM_TITLE, HelpDialog.LOG_RAM_MSG) }
        binding.helpQrTransfer.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.QR_TRANSFER_TITLE, HelpDialog.QR_TRANSFER_MSG) }
        binding.helpAppLanguage.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.LANGUAGE_TITLE, HelpDialog.LANGUAGE_MSG) }
        binding.helpDayNightTheme.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.DAY_NIGHT_THEME_TITLE, HelpDialog.DAY_NIGHT_THEME_MSG) }
        binding.helpSecurityHealth.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.HEALTH_SCORE_TITLE, HelpDialog.HEALTH_SCORE_MSG) }
        binding.helpRetryThrottle.setOnClickListener { HelpDialog.show(ctx(), HelpDialog.RETRY_THROTTLE_TITLE, HelpDialog.RETRY_THROTTLE_MSG) }
    }

    private fun setupCrashLogButton() {
        val crashFile = app.getLastCrashFile()
        if (crashFile.exists() && crashFile.length() > 0L) {
            binding.btnViewCrashLog.visibility = View.VISIBLE
            binding.btnViewCrashLog.setOnClickListener {
                val txt = runCatching { crashFile.readText(Charsets.UTF_8) }.getOrDefault("Unable to read log")
                NullShieldDialogBuilder(requireContext())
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
        binding.btnCustomizeSettings.setOnClickListener { showCustomizeSettingsDialog() }
        binding.etSearchSettings.doAfterTextChanged { txt ->
            settingsSearchQuery = txt?.toString()?.trim()?.lowercase(Locale.ROOT).orEmpty()
            val cur = app.configStore.current
            applySettingsLayout(cur, AppThemeCatalog.resolveEffective(requireContext(), cur))
        }
        setupCollapsibleSectionHeaders()

        binding.rowAppTheme.setOnClickListener { showThemePickerDialog() }
        binding.rowPowerButtonStyle.setOnClickListener {
            val cfg = app.configStore.current
            PowerButtonPickerDialog.show(
                context = requireContext(),
                theme = AppThemeCatalog.resolveEffective(requireContext(), cfg),
                currentStyleId = cfg.powerButtonStyleId,
                currentSpeedId = cfg.powerButtonSpeed,
                currentIconId = cfg.powerButtonIcon
            ) { style, speed, icon ->
                app.configStore.update { cur ->
                    cur.copy(
                        powerButtonStyleId = style.id,
                        powerButtonSpeed = speed.id,
                        powerButtonIcon = icon.id
                    )
                }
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
        binding.rowDnsBenchmark.setOnClickListener { runDnsBenchmark() }
        binding.rowTldBlocker.setOnClickListener { showTldBlockerDialog() }
        binding.rowNetworkAutoProfile.setOnClickListener { showNetworkAutoProfileDialog() }
        binding.rowAutoBackup.setOnClickListener { showAutoBackupDialog() }
        binding.btnRefreshSettings.setOnClickListener {
            val cur = app.configStore.current
            val t = AppThemeCatalog.resolveEffective(requireContext(), cur)
            renderConfig(cur, t)
            renderBatteryStatus(t)
            Toast.makeText(requireContext(), "Settings refreshed", Toast.LENGTH_SHORT).show()
        }
        binding.rowAutoProtectTimer.setOnClickListener { showAutoProtectTimerDialog() }
        binding.rowDgaHeuristic.setOnClickListener { showDgaSensitivityDialog() }
        binding.rowSplitHorizon.setOnClickListener { showSplitHorizonDialog() }
        binding.rowWatchlistManager.setOnClickListener { showWatchlistManagerDialog() }
        binding.rowDnsLeakTest.setOnClickListener { runDnsLeakTest() }
        binding.rowLogCapacityRam.setOnClickListener { showLogCapacityAndRamDialog() }
        binding.rowConfigProfiles.setOnClickListener { showConfigProfilesDialog() }
        binding.btnQrShare.setOnClickListener { QrTransferHelper.showExportQrDialog(requireContext(), app, AppThemeCatalog.resolveEffective(requireContext(), app.configStore.current)) }
        binding.btnQrImport.setOnClickListener { QrTransferHelper.showImportCodeDialog(requireContext(), app) }
        binding.rowAppLanguage.setOnClickListener { showLanguagePickerDialog() }
        binding.rowDayNightTheme.setOnClickListener { showDayNightThemeDialog() }
        binding.rowSecurityHealth.setOnClickListener { showSecurityHealthDialog() }
        binding.switchRetryThrottle.setOnCheckedChangeListener { _, isChecked ->
            if (!suppressUiListeners) app.configStore.update { it.copy(retryStormAutoThrottleEnabled = isChecked) }
        }
        binding.btnExportEncryptedJson.setOnClickListener { promptEncryptAndExport() }
        binding.switchBlockPunycode.setOnCheckedChangeListener { _, isChecked -> if (!suppressUiListeners) app.configStore.update { it.copy(blockPunycodeEnabled = isChecked) } }
        binding.switchBlockNrd.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.setNrdBlockingEnabled(isChecked)
            if (isChecked) {
                Toast.makeText(requireContext(), "NRD list enabled — syncing…", Toast.LENGTH_SHORT).show()
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
            }
        }
        binding.switchDnsRebinding.setOnCheckedChangeListener { _, isChecked -> if (!suppressUiListeners) app.configStore.update { it.copy(dnsRebindingProtection = isChecked) } }
        binding.switchBlockAaaa.setOnCheckedChangeListener { _, isChecked -> if (!suppressUiListeners) app.configStore.update { it.copy(blockAaaaEnabled = isChecked) } }
        binding.switchNotifyNewApps.setOnCheckedChangeListener { _, isChecked -> if (!suppressUiListeners) app.configStore.update { it.copy(notifyNewAppsEnabled = isChecked) } }
        binding.rowBlockMode.setOnClickListener { showBlockModeDialog() }
        binding.rowBypassedApps.setOnClickListener {
            (activity as? MainActivity)?.navigateToRulesApps()
        }
        binding.rowTrustedWifi.setOnClickListener { showTrustedWifiDialog() }
        binding.rowSelfTest.setOnClickListener { runSelfTest() }
        binding.rowDomainTester.setOnClickListener { SiteAnalyzerDialog.show(requireContext(), app) }

        binding.rowClearCache.setOnClickListener {
            app.dnsCache.clear()
            Toast.makeText(requireContext(), "Local DNS cache cleared", Toast.LENGTH_SHORT).show()
        }

        binding.rowResetStats.setOnClickListener {
            NullShieldDialogBuilder(requireContext())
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

        binding.switchAutoUpdateApp.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoUpdateAppEnabled = isChecked) }
            val ctx = requireContext()
            SyncScheduler.scheduleAppAutoUpdate(ctx, isChecked, app.configStore.current.syncWifiOnly)
            if (isChecked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !ctx.packageManager.canRequestPackageInstalls()) {
                Toast.makeText(ctx, "Grant 'Install unknown apps' once so 24h silent updates can install automatically", Toast.LENGTH_LONG).show()
                runCatching {
                    startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}")))
                }
            }
        }

        binding.switchAutoSyncLists.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(autoSyncListsEnabled = isChecked) }
            SyncScheduler.scheduleDaily(requireContext(), app.configStore.current.syncWifiOnly, isChecked)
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
        val btnSpeed = PowerButtonSpeed.byId(cfg.powerButtonSpeed)
        val btnIcon = PowerButtonIcon.byId(cfg.powerButtonIcon)
        binding.tvCurrentButtonStyleName.text = "${btnStyle.displayName} · ${btnSpeed.label} · ${btnIcon.label}"
        binding.tvCurrentButtonStyleName.setTextColor(theme.accent)
        binding.previewPowerButtonStyle.configure(theme, theme.accent, true, btnStyle.id, btnSpeed.id, btnIcon.id)

        val visibleCount = listOf(
            cfg.showHomeBlockRate,
            cfg.showHomeChart24h,
            cfg.showHomeActiveDns,
            cfg.showHomeTopInsights,
            cfg.showHomeRecentBlocked
        ).count { it }
        binding.tvHomeCardsSummary.text = "$visibleCount / 5 cards visible on Home"

        binding.switchAlwaysOn.isChecked = cfg.alwaysOnEnabled
        binding.switchAutoUpdateApp.isChecked = cfg.autoUpdateAppEnabled
        binding.switchAutoSyncLists.isChecked = cfg.autoSyncListsEnabled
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

        binding.tvTldBlockerSummary.text = if (cfg.blockedTlds.isNotEmpty()) {
            val preview = cfg.blockedTlds.sorted().take(4).joinToString(", ") { ".$it" }
            val extra = if (cfg.blockedTlds.size > 4) " +${cfg.blockedTlds.size - 4}" else ""
            "Active (${cfg.blockedTlds.size}) · $preview$extra"
        } else {
            "Off · 0 blocked extensions"
        }

        binding.tvNetworkAutoProfileSummary.text = if (cfg.networkProfileAutoEnabled) {
            "Active · Wi-Fi: ${cfg.wifiProfile.name} · Mobile: ${cfg.mobileProfile.name}"
        } else {
            "Off · Same profile on Wi-Fi and Mobile"
        }

        binding.tvAppLanguageSummary.text = if (cfg.appLanguage == "hr") "Hrvatski (HR)" else "English (EN)"
        binding.tvDayNightSummary.text = if (cfg.autoDayNightThemeEnabled) {
            "Auto · Day: ${AppThemeCatalog.byId(cfg.dayThemeId).name} · Night: ${AppThemeCatalog.byId(cfg.nightThemeId).name}"
        } else {
            "Off · Manual single theme"
        }
        binding.switchRetryThrottle.isChecked = cfg.retryStormAutoThrottleEnabled
        binding.tvSecurityHealthSummary.text = "Score: ${computeSecurityHealthScore(cfg)}% · Tap to audit & fix"

        binding.switchBlockPunycode.isChecked = cfg.blockPunycodeEnabled
        binding.switchBlockNrd.isChecked = cfg.blockNrdEnabled
        binding.switchDnsRebinding.isChecked = cfg.dnsRebindingProtection
        binding.switchBlockAaaa.isChecked = cfg.blockAaaaEnabled
        binding.switchNotifyNewApps.isChecked = cfg.notifyNewAppsEnabled

        binding.tvAutoProtectSummary.text = if (cfg.unprotectedAutoProtectMin > 0) "Active · Auto-protect ${cfg.unprotectedAutoProtectMin}m after manual stop" else "Off · Stay off when manually stopped"
        binding.tvDgaSummary.text = "${cfg.dgaSensitivity.name} · Local Shannon-entropy malware detector"
        binding.tvSplitHorizonSummary.text = if (cfg.splitHorizonEnabled && cfg.splitHorizonDnsIp.isNotBlank()) "Active · ${cfg.splitHorizonDomains.joinToString(", ") { ".$it" }} -> ${cfg.splitHorizonDnsIp}" else "Off · Forward local suffixes to router/NAS DNS"
        binding.tvWatchlistSummary.text = "${cfg.watchlistDomains.size} domains · ${cfg.watchlistApps.size} apps pinned"
        val rtMem = Runtime.getRuntime()
        val usedMb = (rtMem.totalMemory() - rtMem.freeMemory()) / (1024L * 1024L)
        binding.tvLogRamSummary.text = "Buffer: ${cfg.logCapacity} · Cache: ${app.dnsCache.size()} · Heap: ${usedMb} MB"
        val activeProfName = cfg.savedProfiles.firstOrNull { it.id == cfg.activeNamedProfileId }?.name
        binding.tvConfigProfilesSummary.text = if (activeProfName != null) "Active: $activeProfName · ${cfg.savedProfiles.size} saved" else "${cfg.savedProfiles.size} saved snapshots (Home / Work / Travel)"

        binding.tvAutoBackupSummary.text = if (cfg.autoBackupEnabled && cfg.autoBackupUri.isNotBlank()) {
            val whenStr = if (cfg.lastAutoBackupMs > 0L) {
                DateUtils.getRelativeTimeSpanString(cfg.lastAutoBackupMs, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS)
            } else {
                "Ready"
            }
            "Enabled · Last saved: $whenStr"
        } else {
            "Off · Tap to choose auto-backup JSON file"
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
        val activeSpec = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)
        val dlgBinding = DialogThemePickerBinding.inflate(layoutInflater)

        ThemeStyler.styleChip(dlgBinding.chipThemeAll, activeSpec)
        ThemeStyler.styleChip(dlgBinding.chipThemeDark, activeSpec)
        ThemeStyler.styleChip(dlgBinding.chipThemeWhite, activeSpec)
        ThemeStyler.styleChip(dlgBinding.chipThemeGray, activeSpec)

        var selectedGroup: ThemeGroup? = null // Default: All (35) with Editorial Dark #1, White #2, Gray #3 at top
        dlgBinding.chipThemeAll.isChecked = true

        val dialog = NullShieldDialogBuilder(ctx)
            .setTitle("Choose Layout & Theme (${AppThemeCatalog.ALL.size})")
            .setBadge("BENTO MODERN")
            .setView(dlgBinding.root)
            .setNegativeButton("Close", null)
            .create()

        fun populateList(group: ThemeGroup?) {
            dlgBinding.containerThemeOptions.removeAllViews()
            val items = if (group == null) AppThemeCatalog.ALL else AppThemeCatalog.byGroup(group)
            val inflater = LayoutInflater.from(ctx)
            val curId = app.configStore.current.themeId

            for (spec in items) {
                val row = ItemThemeOptionBinding.inflate(inflater, dlgBinding.containerThemeOptions, false)
                val isSelected = spec.id == curId
                val highlightCol = if (spec.isEditorial) spec.accentSecondary else spec.accent

                val dp = resources.displayMetrics.density
                row.root.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = if (spec.isEditorial) 3f * dp else spec.cardCornerDp.coerceIn(6f, 16f) * dp
                    setColor(spec.bg)
                    setStroke(((if (isSelected) 2f else 1f) * dp).toInt().coerceAtLeast(1), if (isSelected) highlightCol else spec.outline)
                }

                styleDot(row.swatchBg, spec.bg, spec.outline)
                styleDot(row.swatchSurface, spec.surface, spec.outline)
                styleDot(row.swatchAccent, highlightCol, spec.outline)

                row.tvThemeItemName.text = spec.name
                row.tvThemeItemName.setTextColor(spec.textPrimary)
                row.tvThemeItemSub.text = spec.subtitle
                row.tvThemeItemSub.setTextColor(spec.textSecondary)

                if (isSelected) {
                    row.tvThemeActiveTag.visibility = View.VISIBLE
                    row.tvThemeActiveTag.background = ThemeStyler.pillDrawable(ctx, spec, spec.accentContainer, highlightCol)
                    row.tvThemeActiveTag.setTextColor(highlightCol)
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
                R.id.chipThemeDark -> ThemeGroup.DARK
                R.id.chipThemeWhite -> ThemeGroup.WHITE
                R.id.chipThemeGray -> ThemeGroup.GRAY
                else -> null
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
        NullShieldDialogBuilder(requireContext())
            .setTitle("Preview Brand Setup Guide")
            .setSingleChoiceItems(labels, currentIdx) { dialog, which ->
                dialog.dismiss()
                selectedOemBrand = brands[which]
                val cfg = app.configStore.current
                renderOemGuide(cfg, AppThemeCatalog.resolveEffective(requireContext(), cfg))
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
        NullShieldDialogBuilder(requireContext())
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
                val builder = NullShieldDialogBuilder(requireContext())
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
                NullShieldDialogBuilder(requireContext())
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !ctx.packageManager.canRequestPackageInstalls()) {
            Toast.makeText(ctx, "Allow 'Install unknown apps' for NullShield, then tap Download & Install again", Toast.LENGTH_LONG).show()
            runCatching {
                startActivity(
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                )
            }
            return
        }
        Toast.makeText(ctx, "Downloading APK update…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.downloadAndPrepareApk(ctx, apkUrl)
            if (!isAdded) return@launch
            res.onSuccess { apkFile ->
                val ok = UpdateChecker.installApkSession(requireContext(), apkFile, silent = false)
                if (!ok) {
                    try {
                        startActivity(UpdateChecker.buildInstallIntent(requireContext(), apkFile))
                    } catch (e: Exception) {
                        Toast.makeText(requireContext(), "Install launch failed: ${e.message}", Toast.LENGTH_LONG).show()
                    }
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
        NullShieldDialogBuilder(requireContext())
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
        NullShieldDialogBuilder(requireContext())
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
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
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

        dlg.btnRefreshTrustedWifi.background = ThemeStyler.pillDrawable(ctx, theme)
        dlg.btnRefreshTrustedWifi.setColorFilter(theme.textSecondary)
        dlg.btnClearTrustedWifi.background = ThemeStyler.pillDrawable(ctx, theme)
        dlg.btnClearTrustedWifi.setColorFilter(theme.textSecondary)
        dlg.btnRefreshTrustedWifi.setOnClickListener {
            RuntimeState.refreshSystemNetworkFlags(ctx)
            rebuildSsidRows()
            Toast.makeText(ctx, "Trusted Wi-Fi list refreshed", Toast.LENGTH_SHORT).show()
        }
        dlg.btnClearTrustedWifi.setOnClickListener {
            val count = app.configStore.current.trustedWifiSsids.size
            if (count == 0) {
                Toast.makeText(ctx, "No saved Wi-Fi networks to clear", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            NullShieldDialogBuilder(ctx)
                .setTitle("Clear Trusted Wi-Fi List?")
                .setMessage("Remove all $count saved trusted Wi-Fi network(s)?")
                .setPositiveButton("Clear") { _, _ ->
                    app.configStore.clearTrustedWifis()
                    RuntimeState.refreshSystemNetworkFlags(ctx)
                    rebuildSsidRows()
                    Toast.makeText(ctx, "Trusted Wi-Fi list cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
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

        NullShieldDialogBuilder(ctx)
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
            NullShieldDialogBuilder(requireContext())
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
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val available = UpstreamPresets.allAvailable(cfg)
        val options = available.map { preset ->
            StyledOptionItem(
                id = preset.id,
                title = preset.shortName,
                subtitle = preset.endpoint,
                topBadge = preset.protocol.name,
                topBadgeHighlight = preset.id == cfg.upstreamId
            )
        }.toMutableList()
        options.add(
            StyledOptionItem(
                id = "__benchmark__",
                title = "Run Speed Benchmark",
                description = "Measure real latency of every server on this network",
                isActionRow = true,
                actionHint = "(Auto-test)",
                actionIconRes = R.drawable.ic_dns
            )
        )
        options.add(
            StyledOptionItem(
                id = "__add__",
                title = "Add Custom DNS Profile",
                description = "Configure custom DoH, DoT, or UDP resolver",
                isActionRow = true,
                actionHint = "(+ New)",
                actionIconRes = R.drawable.ic_nav_settings
            )
        )
        if (cfg.customDnsProfiles.isNotEmpty()) {
            options.add(
                StyledOptionItem(
                    id = "__manage__",
                    title = "Manage Saved Custom Profiles",
                    description = "Edit or remove ${cfg.customDnsProfiles.size} custom server(s)",
                    isActionRow = true,
                    actionHint = "(${cfg.customDnsProfiles.size})",
                    actionIconRes = R.drawable.ic_nav_rules
                )
            )
        }

        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = theme,
            title = "Primary Upstream DNS",
            subtitle = "SELECT ENCRYPTED RESOLVER",
            headerPill = "${available.size} SERVERS",
            iconRes = R.drawable.ic_dns,
            options = options,
            selectedId = cfg.upstreamId,
            applyButtonText = "APPLY DNS",
            onActionRowClick = { item ->
                when (item.id) {
                    "__benchmark__" -> runDnsBenchmark()
                    "__add__" -> showCustomDnsDialog(existing = null)
                    "__manage__" -> showManageCustomProfilesDialog()
                }
            },
            onApply = { chosen ->
                app.configStore.update { it.copy(upstreamId = chosen.id) }
                app.dnsCache.clear()
            }
        )
    }

    private fun showManageCustomProfilesDialog() {
        val profiles = app.configStore.current.customDnsProfiles
        if (profiles.isEmpty()) return
        val names = profiles.map { "${it.name} (${it.protocol.name}: ${it.endpoint})" }.toTypedArray()
        NullShieldDialogBuilder(requireContext())
            .setTitle("Saved Custom DNS Profiles")
            .setItems(names) { _, which ->
                val prof = profiles[which]
                val actions = arrayOf("Edit profile", "Delete profile")
                NullShieldDialogBuilder(requireContext())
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
            .setNeutralButton("Clear All") { _, _ ->
                NullShieldDialogBuilder(requireContext())
                    .setTitle("Clear Custom DNS Profiles?")
                    .setMessage("Delete all ${profiles.size} saved custom DNS profile(s)?")
                    .setPositiveButton("Clear") { _, _ ->
                        app.configStore.clearCustomDnsProfiles()
                        Toast.makeText(requireContext(), "Custom DNS profiles cleared", Toast.LENGTH_SHORT).show()
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showFallbackSelectorDialog() {
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val available = UpstreamPresets.allAvailable(cfg)
        val options = mutableListOf(
            StyledOptionItem(
                id = UpstreamPresets.NONE_ID,
                title = "Disabled",
                description = "No fallback server if primary resolver times out",
                topBadge = "OFF"
            )
        )
        available.forEach { preset ->
            options.add(
                StyledOptionItem(
                    id = preset.id,
                    title = preset.shortName,
                    subtitle = preset.endpoint,
                    topBadge = preset.protocol.name,
                    topBadgeHighlight = preset.id == cfg.fallbackUpstreamId
                )
            )
        }
        val selectedId = cfg.fallbackUpstreamId.ifBlank { UpstreamPresets.NONE_ID }

        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = theme,
            title = "Fallback DNS Resolver",
            subtitle = "FAILOVER BACKUP SERVER",
            headerPill = "FAILOVER",
            iconRes = R.drawable.ic_dns,
            options = options,
            selectedId = selectedId,
            applyButtonText = "APPLY FALLBACK",
            onApply = { chosen ->
                app.configStore.update { it.copy(fallbackUpstreamId = chosen.id) }
                app.dnsCache.clear()
            }
        )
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

        NullShieldDialogBuilder(requireContext())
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
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val options = listOf(
            StyledOptionItem(
                id = BlockMode.ZERO_IP.name,
                title = "0.0.0.0 / :: (Zero IP)",
                description = "Instant null route — avoids app retry storms & saves battery",
                topBadge = "RECOMMENDED",
                topBadgeHighlight = true
            ),
            StyledOptionItem(
                id = BlockMode.NXDOMAIN.name,
                title = "NXDOMAIN + SOA",
                description = "RFC-compliant non-existent domain response",
                topBadge = "RFC STANDARD"
            )
        )
        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = theme,
            title = "Blocked Response Mode",
            subtitle = "DNS BLOCKING REPLY",
            headerPill = "2 MODES",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = cfg.blockMode.name,
            applyButtonText = "APPLY MODE",
            onApply = { chosen ->
                val mode = runCatching { BlockMode.valueOf(chosen.id) }.getOrDefault(BlockMode.ZERO_IP)
                app.configStore.update { it.copy(blockMode = mode) }
                app.dnsCache.clear()
            }
        )
    }

    private fun runDnsBenchmark() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val servers = UpstreamPresets.allAvailable(cfg)
        Toast.makeText(ctx, "Benchmarking ${servers.size} DNS servers…", Toast.LENGTH_SHORT).show()
        binding.tvDnsBenchmarkSummary.text = "Testing ${servers.size} servers in parallel…"

        viewLifecycleOwner.lifecycleScope.launch {
            val results = withContext(Dispatchers.IO) {
                val resolver = DnsUpstreamResolver()
                try {
                    val query = DnsCodec.buildSimpleQuery("cloudflare.com", 1, txId = 0x5B21)
                    coroutineScope {
                        servers.map { preset ->
                            async {
                                val startNs = System.nanoTime()
                                val resp = runCatching { resolver.resolve(query, preset) }.getOrNull()
                                val ms = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                                Pair(preset, if (resp != null) ms else -1L)
                            }
                        }.awaitAll()
                    }
                } finally {
                    resolver.close()
                }
            }

            if (!isAdded || _binding == null) return@launch
            val sorted = results.sortedWith(compareBy<Pair<UpstreamPreset, Long>> { it.second < 0L }.thenBy { it.second })
            val fastest = sorted.firstOrNull { it.second > 0L }
            binding.tvDnsBenchmarkSummary.text = if (fastest != null) {
                "Fastest: ${fastest.first.shortName} (${fastest.second} ms)"
            } else {
                "Benchmark failed — check internet connection"
            }

            val options = sorted.mapIndexed { idx, (preset, ms) ->
                val badge = if (ms > 0L) {
                    if (idx == 0) "${ms} ms · FASTEST" else "$ms ms"
                } else {
                    "TIMEOUT"
                }
                StyledOptionItem(
                    id = preset.id,
                    title = preset.shortName,
                    subtitle = preset.endpoint,
                    description = "Protocol: ${preset.protocol.name}" + if (preset.id == cfg.upstreamId) " · Currently active" else "",
                    topBadge = badge,
                    topBadgeHighlight = (idx == 0 && ms > 0L)
                )
            }

            StyledDialogHelper.showSingleChoice(
                context = requireContext(),
                theme = theme,
                title = "DNS Speed Benchmark",
                subtitle = "SORTED FASTEST FIRST",
                headerPill = "${sorted.count { it.second > 0L }}/${sorted.size} OK",
                iconRes = R.drawable.ic_dns,
                options = options,
                selectedId = fastest?.first?.id ?: cfg.upstreamId,
                applyButtonText = "USE SELECTED",
                onApply = { chosen ->
                    app.configStore.update { it.copy(upstreamId = chosen.id) }
                    app.dnsCache.clear()
                    Toast.makeText(requireContext(), "Primary DNS set to ${chosen.title}", Toast.LENGTH_SHORT).show()
                }
            )
        }
    }

    private fun showTldBlockerDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val presetIds = TldCatalog.PRESETS.map { it.tld }.toSet()
        val customExtras = cfg.blockedTlds.filterNot { it in presetIds }.sorted()

        val options = TldCatalog.PRESETS.map { p ->
            StyledOptionItem(
                id = p.tld,
                title = ".${p.tld}",
                description = p.description,
                topBadge = p.category,
                topBadgeHighlight = p.tld in cfg.blockedTlds
            )
        } + customExtras.map { custom ->
            StyledOptionItem(
                id = custom,
                title = ".$custom",
                description = "Custom blocked top-level domain",
                topBadge = "CUSTOM",
                topBadgeHighlight = true
            )
        }

        val addCustomRow = StyledOptionItem(
            id = "__add_custom_tld__",
            title = "Add Custom TLD Extension",
            description = "Block any custom extension (e.g. .ru, .cn, .info)",
            isActionRow = true,
            actionHint = "(+ Add)",
            actionIconRes = R.drawable.ic_nav_rules
        )

        StyledDialogHelper.showMultiChoice(
            context = ctx,
            theme = theme,
            title = "TLD Extension Blocker",
            subtitle = "BLOCK ENTIRE TOP-LEVEL DOMAINS",
            headerPill = "${cfg.blockedTlds.size} ACTIVE",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            initialSelectedIds = cfg.blockedTlds,
            applyButtonText = "SAVE TLDS",
            extraActionRow = addCustomRow,
            onExtraActionClick = { showAddCustomTldDialog() },
            onSave = { selected ->
                app.configStore.setBlockedTlds(selected)
                Toast.makeText(ctx, "Saved ${selected.size} blocked TLD(s)", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun showAddCustomTldDialog() {
        val ctx = requireContext()
        val input = EditText(ctx).apply {
            hint = "e.g. .zip or mov"
            setSingleLine(true)
            setPadding(42, 28, 42, 28)
        }
        NullShieldDialogBuilder(ctx)
            .setTitle("Add Custom Blocked TLD")
            .setView(input)
            .setPositiveButton("Block TLD") { _, _ ->
                val raw = input.text?.toString() ?: ""
                if (app.configStore.setBlockedTld(raw, true)) {
                    Toast.makeText(ctx, "Blocked *.${raw.trim().trimStart('.')}", Toast.LENGTH_SHORT).show()
                    showTldBlockerDialog()
                } else {
                    Toast.makeText(ctx, "Invalid TLD (2-24 letters/digits)", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showNetworkAutoProfileDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)

        val options = listOf(
            StyledOptionItem(
                id = "toggle",
                title = if (cfg.networkProfileAutoEnabled) "Disable Auto-Profile" else "Enable Auto-Profile",
                description = if (cfg.networkProfileAutoEnabled) "Currently switches automatically on Wi-Fi / Mobile" else "Automatically switch profile when changing network type",
                topBadge = if (cfg.networkProfileAutoEnabled) "ACTIVE" else "OFF",
                topBadgeHighlight = cfg.networkProfileAutoEnabled
            ),
            StyledOptionItem(
                id = "wifi",
                title = "Wi-Fi Profile",
                subtitle = "Current: ${cfg.wifiProfile.name}",
                description = "Profile applied automatically when connected to Wi-Fi",
                isActionRow = true,
                actionHint = cfg.wifiProfile.name,
                actionIconRes = R.drawable.ic_shield_filled
            ),
            StyledOptionItem(
                id = "mobile",
                title = "Mobile Data Profile",
                subtitle = "Current: ${cfg.mobileProfile.name}",
                description = "Profile applied automatically on cellular 4G / 5G",
                isActionRow = true,
                actionHint = cfg.mobileProfile.name,
                actionIconRes = R.drawable.ic_dns
            )
        )

        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "Network Auto-Profile",
            subtitle = "WI-FI VS. MOBILE DATA",
            headerPill = if (cfg.networkProfileAutoEnabled) "AUTO ON" else "AUTO OFF",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = if (cfg.networkProfileAutoEnabled) "toggle" else "",
            instantSelect = true,
            cancelButtonText = "Close",
            onActionRowClick = { item ->
                if (item.id == "wifi") {
                    showPickSingleNetworkProfileDialog(isWifi = true)
                } else if (item.id == "mobile") {
                    showPickSingleNetworkProfileDialog(isWifi = false)
                }
            },
            onApply = { chosen ->
                if (chosen.id == "toggle") {
                    val next = !cfg.networkProfileAutoEnabled
                    app.configStore.update { it.copy(networkProfileAutoEnabled = next) }
                    Toast.makeText(ctx, if (next) "Network Auto-Profile enabled" else "Network Auto-Profile disabled", Toast.LENGTH_SHORT).show()
                }
            }
        )
    }

    private fun showPickSingleNetworkProfileDialog(isWifi: Boolean) {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val current = if (isWifi) cfg.wifiProfile else cfg.mobileProfile
        val options = listOf(
            StyledOptionItem(FilterProfile.LIGHT.name, "Light", subtitle = "StevenBlack + Peter Lowe", description = "Minimal battery & RAM"),
            StyledOptionItem(FilterProfile.BALANCED.name, "Balanced", subtitle = "HaGeZi Normal + Threat Intel + Xiaomi", description = "Optimal daily blocking", topBadge = "RECOMMENDED", topBadgeHighlight = true),
            StyledOptionItem(FilterProfile.STRICT.name, "Strict", subtitle = "HaGeZi Pro + OISD Big + AdGuard", description = "Maximum data savings & defense")
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = if (isWifi) "Wi-Fi Profile" else "Mobile Data Profile",
            subtitle = if (isWifi) "APPLIED ON WI-FI" else "APPLIED ON CELLULAR",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = current.name,
            applyButtonText = "SAVE",
            onApply = { chosen ->
                val profile = runCatching { FilterProfile.valueOf(chosen.id) }.getOrDefault(FilterProfile.BALANCED)
                app.configStore.update { cur ->
                    if (isWifi) cur.copy(wifiProfile = profile, networkProfileAutoEnabled = true)
                    else cur.copy(mobileProfile = profile, networkProfileAutoEnabled = true)
                }
                showNetworkAutoProfileDialog()
            }
        )
    }

    private fun showAutoBackupDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val hasTarget = cfg.autoBackupUri.isNotBlank()

        val options = mutableListOf(
            StyledOptionItem(
                id = "choose",
                title = if (hasTarget) "Change Auto-Backup File" else "Choose Auto-Backup File",
                description = "Pick a JSON file location for automatic saves on every change",
                topBadge = "SETUP",
                topBadgeHighlight = true
            )
        )
        if (hasTarget) {
            options.add(
                StyledOptionItem(
                    id = "now",
                    title = "Backup Now",
                    description = "Immediately write latest settings & rules to auto-backup file",
                    topBadge = "SYNC"
                )
            )
            options.add(
                StyledOptionItem(
                    id = "disable",
                    title = "Disable Auto Backup",
                    description = "Stop automatic background JSON writes",
                    topBadge = "OFF"
                )
            )
        }

        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "Auto JSON Backup",
            subtitle = "AUTOMATIC CONFIG PROTECTION",
            headerPill = if (cfg.autoBackupEnabled && hasTarget) "ENABLED" else "OFF",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Close",
            onApply = { chosen ->
                when (chosen.id) {
                    "choose" -> autoBackupCreateLauncher.launch("nullshield-autobackup.json")
                    "now" -> {
                        val ok = app.runAutoBackupNow()
                        Toast.makeText(ctx, if (ok) "Auto backup updated" else "Backup write failed — re-select file", Toast.LENGTH_SHORT).show()
                    }
                    "disable" -> {
                        app.configStore.update { it.copy(autoBackupEnabled = false) }
                        Toast.makeText(ctx, "Auto JSON Backup disabled", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        )
    }

    private fun showAutoProtectTimerDialog() {
        val cfg = app.configStore.current
        val options = listOf(
            StyledOptionItem("0", "Off (Manual)", description = "Stay unprotected until you turn NullShield back on", topBadge = "OFF"),
            StyledOptionItem("5", "5 minutes", description = "Auto re-enable protection 5m after manual stop", topBadge = "5M"),
            StyledOptionItem("15", "15 minutes", description = "Recommended safety net for quick troubleshooting", topBadge = "RECOMMENDED", topBadgeHighlight = true),
            StyledOptionItem("30", "30 minutes", description = "Auto re-enable after half an hour", topBadge = "30M"),
            StyledOptionItem("60", "60 minutes", description = "Auto re-enable after 1 hour", topBadge = "60M")
        )
        StyledDialogHelper.showSingleChoice(
            context = requireContext(), theme = AppThemeCatalog.resolveEffective(requireContext(), cfg), title = "Unprotected Auto-Protect", subtitle = "AUTO-RESTART COUNTDOWN ON STOP",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = cfg.unprotectedAutoProtectMin.toString(), applyButtonText = "SAVE TIMER",
            onApply = { chosen -> app.configStore.update { it.copy(unprotectedAutoProtectMin = chosen.id.toIntOrNull() ?: 0) } }
        )
    }

    private fun showDgaSensitivityDialog() {
        val cfg = app.configStore.current
        val options = listOf(
            StyledOptionItem(DgaSensitivity.OFF.name, "Off", description = "Disable entropy-based heuristic blocking", topBadge = "OFF"),
            StyledOptionItem(DgaSensitivity.LOW.name, "Low (Conservative)", description = "Only flags very long, high-entropy random domains (>=16 chars)", topBadge = "SAFE", topBadgeHighlight = true),
            StyledOptionItem(DgaSensitivity.MEDIUM.name, "Medium (Balanced)", description = "Flags suspicious random malware domains (>=13 chars)", topBadge = "BALANCED"),
            StyledOptionItem(DgaSensitivity.HIGH.name, "High (Aggressive)", description = "Maximum heuristic sensitivity (>=10 chars — may flag CDN hashes)", topBadge = "STRICT")
        )
        StyledDialogHelper.showSingleChoice(
            context = requireContext(), theme = AppThemeCatalog.resolveEffective(requireContext(), cfg), title = "DGA Malware Heuristic", subtitle = "LOCAL SHANNON-ENTROPY ENGINE",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = cfg.dgaSensitivity.name, applyButtonText = "APPLY LEVEL",
            onApply = { chosen -> app.configStore.update { it.copy(dgaSensitivity = runCatching { DgaSensitivity.valueOf(chosen.id) }.getOrDefault(DgaSensitivity.OFF)) } }
        )
    }

    private fun showSplitHorizonDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val container = android.widget.LinearLayout(ctx).apply { orientation = android.widget.LinearLayout.VERTICAL; setPadding(48, 24, 48, 12) }
        val etIp = EditText(ctx).apply { hint = "Router / LAN DNS IP (e.g. 192.168.1.1)"; setText(cfg.splitHorizonDnsIp); setSingleLine(true) }
        val etSuffixes = EditText(ctx).apply { hint = "Local suffixes comma-separated (e.g. local, lan, home)"; setText(cfg.splitHorizonDomains.sorted().joinToString(", ")); setSingleLine(true) }
        container.addView(etIp); container.addView(etSuffixes)
        NullShieldDialogBuilder(ctx).setTitle("Split-Horizon LAN DNS").setView(container)
            .setPositiveButton("Enable & Save") { _, _ ->
                val ip = etIp.text?.toString()?.trim().orEmpty()
                val suffixes = etSuffixes.text?.toString().orEmpty().split(",", " ").map { it.trim().trimStart('.').lowercase(Locale.ROOT) }.filter { it.length >= 2 }.toSet().ifEmpty { setOf("local", "lan", "home") }
                if (ip.isBlank()) Toast.makeText(ctx, "Enter a valid local DNS IP address", Toast.LENGTH_SHORT).show()
                else { app.configStore.update { it.copy(splitHorizonEnabled = true, splitHorizonDnsIp = ip, splitHorizonDomains = suffixes) }; Toast.makeText(ctx, "Split-Horizon enabled -> $ip", Toast.LENGTH_SHORT).show() }
            }
            .setNeutralButton("Disable") { _, _ -> app.configStore.update { it.copy(splitHorizonEnabled = false) } }
            .setNegativeButton("Cancel", null).show()
    }

    private fun showWatchlistManagerDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val totalPinned = cfg.watchlistDomains.size + cfg.watchlistApps.size
        val options = mutableListOf(
            StyledOptionItem("__toggle_notify__", if (cfg.watchlistNotifyEnabled) "Disable Watchlist Alerts" else "Enable Watchlist Alerts", description = "Silent notification whenever a pinned domain or app connects", topBadge = if (cfg.watchlistNotifyEnabled) "ALERTS ON" else "MUTED", topBadgeHighlight = cfg.watchlistNotifyEnabled),
            StyledOptionItem("__refresh_wl__", "Refresh Watchlist", description = "Reload pinned domains and apps", topBadge = "REFRESH", isActionRow = true, actionIconRes = R.drawable.ic_refresh)
        )
        if (totalPinned > 0) {
            options.add(StyledOptionItem("__clear_wl__", "Clear All Pinned ($totalPinned)", description = "Unpin all domains and apps from Watchlist", topBadge = "CLEAR", isActionRow = true, actionIconRes = R.drawable.ic_delete))
        }
        cfg.watchlistDomains.sorted().forEach { d -> options.add(StyledOptionItem("dom:$d", d, description = "Pinned domain · Tap to remove", topBadge = "DOMAIN")) }
        cfg.watchlistApps.sorted().forEach { p -> options.add(StyledOptionItem("app:$p", p, description = "Pinned app · Tap to remove", topBadge = "APP")) }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = AppThemeCatalog.resolveEffective(requireContext(), cfg), title = "Watchlist Manager", subtitle = "PINNED DOMAINS & APPS",
            headerPill = "$totalPinned PINNED", iconRes = R.drawable.ic_warning, options = options, selectedId = "", instantSelect = true, cancelButtonText = "Close",
            onActionRowClick = { action ->
                when (action.id) {
                    "__refresh_wl__" -> showWatchlistManagerDialog()
                    "__clear_wl__" -> {
                        NullShieldDialogBuilder(ctx)
                            .setTitle("Clear Watchlist?")
                            .setMessage("Unpin all $totalPinned pinned domain(s) and app(s)?")
                            .setPositiveButton("Clear") { _, _ ->
                                app.configStore.clearWatchlist()
                                Toast.makeText(ctx, "Watchlist cleared", Toast.LENGTH_SHORT).show()
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                }
            },
            onApply = { chosen ->
                when {
                    chosen.id == "__toggle_notify__" -> app.configStore.update { it.copy(watchlistNotifyEnabled = !it.watchlistNotifyEnabled) }
                    chosen.id.startsWith("dom:") -> app.configStore.toggleWatchlistDomain(chosen.id.removePrefix("dom:"))
                    chosen.id.startsWith("app:") -> app.configStore.toggleWatchlistApp(chosen.id.removePrefix("app:"))
                }
            }
        )
    }

    private fun runDnsLeakTest() {
        val cfg = app.configStore.current
        binding.tvDnsLeakSummary.text = "Running DNS leak & trace check…"
        viewLifecycleOwner.lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val activeUpstream = UpstreamPresets.resolve(cfg)
                val traceLines = runCatching {
                    val conn = (URL("https://1.1.1.1/cdn-cgi/trace").openConnection() as HttpURLConnection).apply { connectTimeout = 4000; readTimeout = 4000 }
                    conn.inputStream.bufferedReader().use { it.readText() }.lines().mapNotNull { line -> val p = line.split("=", limit = 2); if (p.size == 2) p[0] to p[1] else null }.toMap()
                }.getOrDefault(emptyMap())
                val resolver = DnsUpstreamResolver()
                val canaryMs = try {
                    val q = DnsCodec.buildSimpleQuery("cloudflare.com", 1, 0x3A19)
                    val t0 = System.nanoTime()
                    if (resolver.resolve(q, activeUpstream) != null) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else -1L
                } finally { resolver.close() }
                val ip = traceLines["ip"] ?: "Unknown"; val loc = traceLines["loc"] ?: "?"; val colo = traceLines["colo"] ?: "?"
                val privateDns = com.nullshield.dns.vpn.RuntimeState.current.privateDnsActive
                val status = when {
                    privateDns -> "WARNING: Android Private DNS is ON (bypasses NullShield!)"
                    canaryMs > 0L -> "PASS: Tunnel active via ${activeUpstream.shortName} (${canaryMs}ms)"
                    else -> "CHECK: Primary resolver timed out"
                }
                Pair(status, buildString {
                    appendLine(status); appendLine()
                    appendLine("• Active Resolver: ${activeUpstream.name}")
                    appendLine("• Protocol: ${activeUpstream.protocol.name} (${activeUpstream.endpoint})")
                    appendLine("• Anti-DoH Bypass: ${if (cfg.antiDohBypassEnabled) "ENABLED" else "OFF"}")
                    appendLine("• Android Private DNS: ${if (privateDns) "ACTIVE (turn off in Android Settings)" else "Off (OK)"}")
                    appendLine("• External IP: $ip ($loc · edge $colo)")
                })
            }
            if (!isAdded || _binding == null) return@launch
            binding.tvDnsLeakSummary.text = result.first
            NullShieldDialogBuilder(requireContext()).setTitle("DNS Leak Test Result").setMessage(result.second).setPositiveButton("Close", null).show()
        }
    }

    private fun showLogCapacityAndRamDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val rt = Runtime.getRuntime()
        val usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L)
        val maxMb = rt.maxMemory() / (1024L * 1024L)
        val dbKb = (app.domainEngine.compiledRuleCount * 8L) / 1024L
        val options = listOf(
            StyledOptionItem("500", "500 entries (Compact)", description = "Minimal RAM usage · ideal for 4-6 GB devices", topBadge = "DEFAULT", topBadgeHighlight = cfg.logCapacity == 500),
            StyledOptionItem("2000", "2,000 entries (Extended)", description = "Keeps several hours of DNS activity in memory", topBadge = "2K", topBadgeHighlight = cfg.logCapacity == 2000),
            StyledOptionItem("5000", "5,000 entries (Power User)", description = "Deep history for long diagnostics (~1.5 MB extra)", topBadge = "5K", topBadgeHighlight = cfg.logCapacity == 5000)
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = AppThemeCatalog.resolveEffective(requireContext(), cfg), title = "Log Buffer & RAM Monitor",
            subtitle = "HEAP ${usedMb}/${maxMb}MB · RULES ~${dbKb}KB · CACHE ${app.dnsCache.size()}",
            headerPill = "${cfg.logCapacity} MAX", iconRes = R.drawable.ic_nav_logs, options = options, selectedId = cfg.logCapacity.toString(), applyButtonText = "SET CAPACITY",
            onApply = { chosen ->
                val cap = chosen.id.toIntOrNull() ?: 500
                app.configStore.update { it.copy(logCapacity = cap) }
                app.activityLog.setCapacity(cap)
                Toast.makeText(ctx, "Log capacity set to $cap entries", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun showConfigProfilesDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val options = cfg.savedProfiles.map { sp ->
            StyledOptionItem(sp.id, sp.name, subtitle = "${sp.filterProfile.name} · DNS: ${sp.upstreamId}", description = "${sp.blockedTlds.size} TLDs · ${sp.privacyPackIds.size} privacy packs · DGA ${sp.dgaSensitivity.name}", topBadge = if (sp.id == cfg.activeNamedProfileId) "ACTIVE" else "SAVED", topBadgeHighlight = sp.id == cfg.activeNamedProfileId)
        }.toMutableList()
        options.add(StyledOptionItem("__save_new__", "Save Current Setup as Profile", description = "Snapshot current DNS, Filter Profile, TLDs & Security toggles (e.g. Home, Work, Travel)", isActionRow = true, actionHint = "(+ Save)", actionIconRes = R.drawable.ic_check))
        if (cfg.savedProfiles.isNotEmpty()) {
            options.add(StyledOptionItem("__delete_one__", "Delete a Saved Profile", description = "Remove an old snapshot", isActionRow = true, actionHint = "(Manage)", actionIconRes = R.drawable.ic_delete))
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = AppThemeCatalog.resolveEffective(requireContext(), cfg), title = "Config Profiles", subtitle = "COMPLETE SETUP SNAPSHOTS",
            headerPill = "${cfg.savedProfiles.size} SAVED", iconRes = R.drawable.ic_shield_filled, options = options, selectedId = cfg.activeNamedProfileId, applyButtonText = "LOAD PROFILE",
            onActionRowClick = { item ->
                if (item.id == "__save_new__") {
                    val input = EditText(ctx).apply { hint = "Profile name (e.g. Home, Work, Travel)"; setSingleLine(true); setPadding(42, 28, 42, 28) }
                    NullShieldDialogBuilder(ctx).setTitle("Save Config Profile").setView(input)
                        .setPositiveButton("Save") { _, _ ->
                            val name = input.text?.toString().orEmpty()
                            if (app.configStore.saveNamedProfile(name) != null) Toast.makeText(ctx, "Saved profile '$name'", Toast.LENGTH_SHORT).show()
                        }.setNegativeButton("Cancel", null).show()
                } else if (item.id == "__delete_one__") {
                    val names = cfg.savedProfiles.map { it.name }.toTypedArray()
                    NullShieldDialogBuilder(ctx).setTitle("Delete Config Profile").setItems(names) { _, which ->
                        val target = cfg.savedProfiles[which]
                        app.configStore.deleteNamedProfile(target.id)
                        Toast.makeText(ctx, "Deleted '${target.name}'", Toast.LENGTH_SHORT).show()
                    }.show()
                }
            },
            onApply = { chosen ->
                val applied = app.configStore.applyNamedProfile(chosen.id)
                if (applied != null) {
                    Toast.makeText(ctx, "Loaded profile '${applied.name}' — syncing…", Toast.LENGTH_SHORT).show()
                    app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
                }
            }
        )
    }

    private fun showLanguagePickerDialog() {
        val cfg = app.configStore.current
        val options = listOf(
            StyledOptionItem("en", "English (EN)", description = "Default international interface", topBadge = "EN", topBadgeHighlight = cfg.appLanguage == "en"),
            StyledOptionItem("hr", "Hrvatski (HR)", description = "Hrvatsko sučelje i oznake", topBadge = "HR", topBadgeHighlight = cfg.appLanguage == "hr")
        )
        StyledDialogHelper.showSingleChoice(
            context = requireContext(), theme = AppThemeCatalog.resolveEffective(requireContext(), cfg),
            title = "App Language", subtitle = "ENGLISH / HRVATSKI", iconRes = R.drawable.ic_nav_settings,
            options = options, selectedId = cfg.appLanguage, instantSelect = true, cancelButtonText = "Close",
            onApply = { chosen ->
                app.configStore.update { it.copy(appLanguage = chosen.id) }
                app.applyAppLanguage(chosen.id)
            }
        )
    }

    private fun showDayNightThemeDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val options = listOf(
            StyledOptionItem("toggle", if (cfg.autoDayNightThemeEnabled) "Disable Auto Day/Night" else "Enable Auto Day/Night", description = "Follows Android system Light/Dark mode", topBadge = if (cfg.autoDayNightThemeEnabled) "ON" else "OFF", topBadgeHighlight = cfg.autoDayNightThemeEnabled),
            StyledOptionItem("day", "Day Theme (Light)", subtitle = AppThemeCatalog.byId(cfg.dayThemeId).name, isActionRow = true, actionHint = "PICK", actionIconRes = R.drawable.ic_nav_settings),
            StyledOptionItem("night", "Night Theme (Dark)", subtitle = AppThemeCatalog.byId(cfg.nightThemeId).name, isActionRow = true, actionHint = "PICK", actionIconRes = R.drawable.ic_nav_settings)
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = theme, title = "Auto Day / Night Pair", subtitle = "LIGHT BY DAY · DARK BY NIGHT",
            iconRes = R.drawable.ic_nav_settings, options = options, selectedId = if (cfg.autoDayNightThemeEnabled) "toggle" else "",
            instantSelect = true, cancelButtonText = "Close",
            onActionRowClick = { item ->
                val group = if (item.id == "day") ThemeGroup.WHITE else ThemeGroup.DARK
                val list = AppThemeCatalog.byGroup(group)
                val names = list.map { it.name }.toTypedArray()
                NullShieldDialogBuilder(ctx).setTitle(if (item.id == "day") "Pick Day Theme" else "Pick Night Theme")
                    .setItems(names) { _, which ->
                        val picked = list[which]
                        app.configStore.update { cur ->
                            if (item.id == "day") cur.copy(dayThemeId = picked.id, autoDayNightThemeEnabled = true)
                            else cur.copy(nightThemeId = picked.id, autoDayNightThemeEnabled = true)
                        }
                        val eff = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)
                        app.configStore.update { it.copy(themeId = eff.id) }
                    }.show()
            },
            onApply = { chosen ->
                if (chosen.id == "toggle") {
                    val next = !cfg.autoDayNightThemeEnabled
                    app.configStore.update { it.copy(autoDayNightThemeEnabled = next) }
                    if (next) {
                        val eff = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)
                        app.configStore.update { it.copy(themeId = eff.id) }
                    }
                }
            }
        )
    }

    private fun computeSecurityHealthScore(cfg: AppConfig): Int {
        var score = 0
        if (!com.nullshield.dns.vpn.RuntimeState.current.privateDnsActive) score += 25
        if (cfg.alwaysOnEnabled) score += 15
        if (cfg.antiDohBypassEnabled) score += 15
        if (cfg.blockPunycodeEnabled) score += 15
        if (cfg.dnsRebindingProtection) score += 15
        if (cfg.compiledRuleCount > 0) score += 15
        return score.coerceIn(0, 100)
    }

    private fun showSecurityHealthDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val score = computeSecurityHealthScore(cfg)
        val privDns = com.nullshield.dns.vpn.RuntimeState.current.privateDnsActive
        val options = listOf(
            StyledOptionItem("priv", "Android Private DNS", description = if (privDns) "ON (bypasses NullShield!) — Tap to open Android Settings" else "Off (OK)", topBadge = if (privDns) "FIX" else "OK", topBadgeHighlight = !privDns),
            StyledOptionItem("alwayson", "Always-On Auto-Recovery", description = if (cfg.alwaysOnEnabled) "Enabled" else "Tap to enable 99.9% uptime recovery", topBadge = if (cfg.alwaysOnEnabled) "OK" else "FIX", topBadgeHighlight = cfg.alwaysOnEnabled),
            StyledOptionItem("antidoh", "Anti-DoH Bypass", description = if (cfg.antiDohBypassEnabled) "Enabled" else "Tap to block hardcoded browser DoH", topBadge = if (cfg.antiDohBypassEnabled) "OK" else "FIX", topBadgeHighlight = cfg.antiDohBypassEnabled),
            StyledOptionItem("puny", "Punycode Anti-Phishing", description = if (cfg.blockPunycodeEnabled) "Enabled" else "Tap to block xn-- homograph attacks", topBadge = if (cfg.blockPunycodeEnabled) "OK" else "FIX", topBadgeHighlight = cfg.blockPunycodeEnabled),
            StyledOptionItem("rebind", "DNS Rebinding LAN Shield", description = if (cfg.dnsRebindingProtection) "Enabled" else "Tap to protect local router/NAS", topBadge = if (cfg.dnsRebindingProtection) "OK" else "FIX", topBadgeHighlight = cfg.dnsRebindingProtection),
            StyledOptionItem("sync", "Blocklist Database", description = if (cfg.compiledRuleCount > 0) "${cfg.compiledRuleCount} active rules" else "Not synced yet — tap to sync now", topBadge = if (cfg.compiledRuleCount > 0) "OK" else "SYNC", topBadgeHighlight = cfg.compiledRuleCount > 0)
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = AppThemeCatalog.resolveEffective(requireContext(), cfg),
            title = "Security Health · $score%", subtitle = "TAP ANY 'FIX' ITEM TO RESOLVE",
            headerPill = if (score >= 85) "STRONG" else "ACTION NEEDED", iconRes = R.drawable.ic_shield_filled,
            options = options, selectedId = "", instantSelect = true, cancelButtonText = "Close",
            onApply = { chosen ->
                when (chosen.id) {
                    "priv" -> if (privDns) OemSetupHelper.openPrivateDnsShortcut(ctx)
                    "alwayson" -> app.configStore.update { it.copy(alwaysOnEnabled = true) }
                    "antidoh" -> app.configStore.update { it.copy(antiDohBypassEnabled = true) }
                    "puny" -> app.configStore.update { it.copy(blockPunycodeEnabled = true) }
                    "rebind" -> app.configStore.update { it.copy(dnsRebindingProtection = true) }
                    "sync" -> app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
                }
            }
        )
    }

    private fun promptEncryptAndExport() {
        val ctx = requireContext()
        val input = EditText(ctx).apply {
            hint = "Enter backup password (min 4 chars)"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            setPadding(42, 28, 42, 28)
        }
        NullShieldDialogBuilder(ctx)
            .setTitle("Encrypted AES-256 Backup")
            .setView(input)
            .setPositiveButton("Export") { _, _ ->
                val pw = input.text?.toString().orEmpty()
                if (pw.length < 4) {
                    Toast.makeText(ctx, "Password must be at least 4 characters", Toast.LENGTH_SHORT).show()
                } else {
                    pendingEncryptPassword = pw
                    exportEncryptedLauncher.launch("nullshield-encrypted-v${BuildConfig.VERSION_NAME}.json")
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptDecryptAndImport(encContent: String) {
        val ctx = requireContext()
        val input = EditText(ctx).apply {
            hint = "Enter backup password"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            setPadding(42, 28, 42, 28)
        }
        NullShieldDialogBuilder(ctx)
            .setTitle("Unlock Encrypted Backup")
            .setView(input)
            .setPositiveButton("Decrypt & Import") { _, _ ->
                val pw = input.text?.toString().orEmpty()
                val dec = CryptoBackupHelper.decrypt(encContent, pw)
                dec.onSuccess { plain ->
                    val res = app.configStore.importJson(plain)
                    if (res.isSuccess) {
                        SyncScheduler.scheduleDaily(ctx, app.configStore.current.syncWifiOnly, app.configStore.current.autoSyncListsEnabled)
                        SyncScheduler.scheduleAppAutoUpdate(ctx, app.configStore.current.autoUpdateAppEnabled, app.configStore.current.syncWifiOnly)
                        NullShieldVpnService.reload(ctx)
                        Toast.makeText(ctx, "Encrypted backup restored!", Toast.LENGTH_LONG).show()
                    } else {
                        Toast.makeText(ctx, "Invalid decrypted JSON", Toast.LENGTH_LONG).show()
                    }
                }.onFailure {
                    Toast.makeText(ctx, "Wrong password or corrupted file", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    // =========================================================================
    // FULL SETTINGS LAYOUT CUSTOMIZER (Reorder, Show/Hide, Collapse, Search)
    // =========================================================================
    private data class SettingsSectionMeta(
        val key: String,
        val title: String,
        val sectionView: () -> View,
        val headerView: () -> View,
        val chevronView: () -> TextView,
        val bodyView: () -> ViewGroup,
        val rowsContainer: () -> ViewGroup?,
        val rows: List<SettingsRowMeta>
    )

    private data class SettingsRowMeta(
        val key: String,
        val label: String,
        val viewProvider: () -> View
    )

    private fun buildSettingsCatalog(): List<SettingsSectionMeta> = listOf(
        SettingsSectionMeta(
            key = "updates",
            title = "App Updates (GitHub)",
            sectionView = { binding.secUpdates },
            headerView = { binding.hdrSecUpdates },
            chevronView = { binding.tvToggleSecUpdates },
            bodyView = { binding.bodySecUpdates },
            rowsContainer = { binding.cardUpdatesBody },
            rows = listOf(
                SettingsRowMeta("check_updates", "Check for Updates (GitHub)") { binding.rowCheckUpdates },
                SettingsRowMeta("auto_update_app", "Silent 24h App Auto-Update") { binding.rowAutoUpdateApp },
                SettingsRowMeta("auto_sync_lists", "Silent 24h Blocklist Auto-Sync") { binding.rowAutoSyncLists }
            )
        ),
        SettingsSectionMeta(
            key = "appearance",
            title = "Appearance & Themes",
            sectionView = { binding.secAppearance },
            headerView = { binding.hdrSecAppearance },
            chevronView = { binding.tvToggleSecAppearance },
            bodyView = { binding.bodySecAppearance },
            rowsContainer = { binding.cardAppearanceBody },
            rows = listOf(
                SettingsRowMeta("app_theme", "App Theme (35 Styles)") { binding.rowAppTheme },
                SettingsRowMeta("power_btn", "Power Button Animation") { binding.rowPowerButtonStyle },
                SettingsRowMeta("app_lang", "App Language (EN / HR)") { binding.rowAppLanguage },
                SettingsRowMeta("day_night", "Auto Day / Night Theme Pair") { binding.rowDayNightTheme },
                SettingsRowMeta("home_cards", "Customize Home Cards") { binding.rowCustomizeHome }
            )
        ),
        SettingsSectionMeta(
            key = "always_on",
            title = "Always-On & Reliability",
            sectionView = { binding.secAlwaysOn },
            headerView = { binding.hdrSecAlwaysOn },
            chevronView = { binding.tvToggleSecAlwaysOn },
            bodyView = { binding.bodySecAlwaysOn },
            rowsContainer = { binding.cardAlwaysOnBody },
            rows = listOf(
                SettingsRowMeta("always_on_sw", "Always-On Auto-Recovery") { binding.rowAlwaysOn },
                SettingsRowMeta("auto_boot", "Auto-Start on Boot") { binding.rowAutoBoot },
                SettingsRowMeta("sys_vpn", "System Always-On VPN") { binding.rowSystemAlwaysOnVpn },
                SettingsRowMeta("oem_autostart", "OEM Autostart Settings") { binding.rowOemAutostart },
                SettingsRowMeta("battery_opt", "Battery Optimization") { binding.rowBatteryOptimization },
                SettingsRowMeta("notif_status", "Show Status Notification") { binding.rowShowNotifStatus }
            )
        ),
        SettingsSectionMeta(
            key = "oem_guide",
            title = "Device Setup Guide",
            sectionView = { binding.secOemGuide },
            headerView = { binding.hdrSecOemGuide },
            chevronView = { binding.tvToggleSecOemGuide },
            bodyView = { binding.bodySecOemGuide },
            rowsContainer = { null },
            rows = emptyList()
        ),
        SettingsSectionMeta(
            key = "dns",
            title = "DNS, Firewall & Security",
            sectionView = { binding.secDns },
            headerView = { binding.hdrSecDns },
            chevronView = { binding.tvToggleSecDns },
            bodyView = { binding.bodySecDns },
            rowsContainer = { binding.cardDnsBody },
            rows = listOf(
                SettingsRowMeta("upstream_dns", "Primary Upstream DNS") { binding.rowUpstreamDns },
                SettingsRowMeta("fallback_dns", "Fallback DNS") { binding.rowFallbackDns },
                SettingsRowMeta("dns_bench", "DNS Speed Benchmark") { binding.rowDnsBenchmark },
                SettingsRowMeta("block_mode", "Block Response Mode") { binding.rowBlockMode },
                SettingsRowMeta("app_control", "App Control (Bypass / Block)") { binding.rowBypassedApps },
                SettingsRowMeta("trusted_wifi", "Trusted Wi-Fi Auto-Pause") { binding.rowTrustedWifi },
                SettingsRowMeta("tld_blocker", "Block Risky TLDs") { binding.rowTldBlocker },
                SettingsRowMeta("net_profile", "Auto Profile (Wi-Fi / Mobile)") { binding.rowNetworkAutoProfile },
                SettingsRowMeta("auto_protect", "Unprotected Auto-Protect Timer") { binding.rowAutoProtectTimer },
                SettingsRowMeta("punycode", "IDN / Punycode Anti-Phishing") { binding.rowBlockPunycode },
                SettingsRowMeta("nrd_block", "Block Newly Registered Domains") { binding.rowBlockNrd },
                SettingsRowMeta("dns_rebind", "DNS Rebinding Protection") { binding.rowDnsRebinding },
                SettingsRowMeta("block_aaaa", "Block IPv6 AAAA Queries") { binding.rowBlockAaaa },
                SettingsRowMeta("new_app_alert", "Quick Policy Alert for New Apps") { binding.rowNotifyNewApps },
                SettingsRowMeta("dga_heur", "DGA Anti-Malware Heuristic") { binding.rowDgaHeuristic },
                SettingsRowMeta("split_horizon", "Split-Horizon LAN DNS") { binding.rowSplitHorizon },
                SettingsRowMeta("watchlist", "Watchlist (Pinned Domains & Apps)") { binding.rowWatchlistManager },
                SettingsRowMeta("swr_cache", "Stale-While-Revalidate Cache") { binding.rowSwrCache },
                SettingsRowMeta("https_svcb", "Block HTTPS / SVCB Queries") { binding.rowBlockHttpsSvcb },
                SettingsRowMeta("cname_cloak", "CNAME Cloaking Protection") { binding.rowCnameCloaking },
                SettingsRowMeta("anti_doh", "Anti-DoH Bypass Blocker") { binding.rowAntiDohBypass },
                SettingsRowMeta("ipv6_filter", "IPv6 DNS Filtering") { binding.rowIpv6 },
                SettingsRowMeta("captive_auto", "Auto-Pause Captive Portal") { binding.rowAutoCaptive },
                SettingsRowMeta("app_lock", "Biometric / PIN App Lock") { binding.rowAppLock }
            )
        ),
        SettingsSectionMeta(
            key = "diagnostics",
            title = "Diagnostics & Tools",
            sectionView = { binding.secDiagnostics },
            headerView = { binding.hdrSecDiagnostics },
            chevronView = { binding.tvToggleSecDiagnostics },
            bodyView = { binding.bodySecDiagnostics },
            rowsContainer = { binding.cardDiagnosticsBody },
            rows = listOf(
                SettingsRowMeta("self_test", "Shield & DNS Self-Test") { binding.rowSelfTest },
                SettingsRowMeta("dns_leak", "DNS Leak Test") { binding.rowDnsLeakTest },
                SettingsRowMeta("sec_health", "Security Health Score") { binding.rowSecurityHealth },
                SettingsRowMeta("retry_throttle", "Auto-Throttle Retry Storms") { binding.rowRetryThrottle },
                SettingsRowMeta("log_ram", "Log Buffer & RAM Monitor") { binding.rowLogCapacityRam },
                SettingsRowMeta("cfg_profiles", "Config Profiles (Home/Work)") { binding.rowConfigProfiles },
                SettingsRowMeta("domain_tester", "Domain / Site Analyzer") { binding.rowDomainTester },
                SettingsRowMeta("clear_cache", "Clear DNS Cache") { binding.rowClearCache },
                SettingsRowMeta("reset_stats", "Reset Statistics") { binding.rowResetStats },
                SettingsRowMeta("automation", "Tasker / MacroDroid Intents") { binding.rowAutomationIntents }
            )
        ),
        SettingsSectionMeta(
            key = "backup",
            title = "Backup & Restore",
            sectionView = { binding.secBackup },
            headerView = { binding.hdrSecBackup },
            chevronView = { binding.tvToggleSecBackup },
            bodyView = { binding.bodySecBackup },
            rowsContainer = { binding.bodySecBackup },
            rows = listOf(
                SettingsRowMeta("auto_backup", "Auto JSON Backup") { binding.rowAutoBackup },
                SettingsRowMeta("exp_imp_json", "Export / Import JSON") { binding.rowExportImportJson },
                SettingsRowMeta("qr_transfer", "QR Share & Code Import") { binding.rowQrTransfer },
                SettingsRowMeta("enc_backup", "Encrypted AES-256 Backup") { binding.btnExportEncryptedJson }
            )
        )
    )

    private fun setupCollapsibleSectionHeaders() {
        buildSettingsCatalog().forEach { sec ->
            sec.headerView().setOnClickListener {
                app.configStore.update { cur ->
                    val next = if (sec.key in cur.collapsedSettingsSections) {
                        cur.collapsedSettingsSections - sec.key
                    } else {
                        cur.collapsedSettingsSections + sec.key
                    }
                    cur.copy(collapsedSettingsSections = next)
                }
            }
        }
    }

    private fun resolvedSectionKeys(cfg: AppConfig, catalog: List<SettingsSectionMeta>): List<String> {
        val defaultKeys = catalog.map { it.key }
        val custom = cfg.settingsSectionOrder.filter { it in defaultKeys }
        val missing = defaultKeys.filterNot { it in custom }
        val updatesFirst = if ("updates" in missing) listOf("updates") else emptyList()
        val otherMissing = missing.filterNot { it == "updates" }
        return updatesFirst + custom + otherMissing
    }

    private fun resolvedRowKeys(cfg: AppConfig, sec: SettingsSectionMeta): List<String> {
        val defaultKeys = sec.rows.map { it.key }
        val custom = cfg.settingsRowOrder[sec.key].orEmpty().filter { it in defaultKeys }
        return custom + defaultKeys.filterNot { it in custom }
    }

    private fun applySettingsLayout(cfg: AppConfig, theme: AppThemeSpec) {
        if (_binding == null) return
        val sig = buildString {
            append(theme.id).append('|')
            append(settingsSearchQuery).append('|')
            append(cfg.settingsSectionOrder.joinToString(",")).append('|')
            append(cfg.hiddenSettingsSections.sorted().joinToString(",")).append('|')
            append(cfg.collapsedSettingsSections.sorted().joinToString(",")).append('|')
            append(cfg.hiddenSettingsRows.sorted().joinToString(",")).append('|')
            cfg.settingsRowOrder.entries.sortedBy { it.key }.forEach { (k, v) ->
                append(k).append('=').append(v.joinToString(",")).append(';')
            }
        }
        if (sig == lastSettingsLayoutSig) return
        lastSettingsLayoutSig = sig
        val ctx = requireContext()
        val dp = resources.displayMetrics.density
        val catalog = buildSettingsCatalog()
        val byKey = catalog.associateBy { it.key }
        val orderedSecKeys = resolvedSectionKeys(cfg, catalog)
        val q = settingsSearchQuery

        // 1. Reorder sections inside settingsSectionsContainer without breaking focus
        val container = binding.settingsSectionsContainer
        val orderedViews = orderedSecKeys.mapNotNull { byKey[it]?.sectionView() }
        var needsSectionReorder = container.childCount != orderedViews.size
        if (!needsSectionReorder) {
            for (i in orderedViews.indices) {
                if (container.getChildAt(i) !== orderedViews[i]) {
                    needsSectionReorder = true
                    break
                }
            }
        }
        if (needsSectionReorder) {
            container.removeAllViews()
            orderedViews.forEach { v ->
                (v.parent as? ViewGroup)?.removeView(v)
                container.addView(v)
            }
        }

        // 2. Apply section visibility, collapse state, row ordering, row visibility, and search filter
        for (secKey in orderedSecKeys) {
            val sec = byKey[secKey] ?: continue
            val secHiddenByUser = secKey in cfg.hiddenSettingsSections
            val secCollapsed = secKey in cfg.collapsedSettingsSections
            val secView = sec.sectionView()
            val bodyView = sec.bodyView()
            val chevron = sec.chevronView()

            val rowsHost = sec.rowsContainer()
            var anyRowMatchesSearch = false

            if (rowsHost != null && sec.rows.isNotEmpty()) {
                val rowByKey = sec.rows.associateBy { it.key }
                val orderedRowKeys = resolvedRowKeys(cfg, sec)
                val visibleRowViews = ArrayList<View>(orderedRowKeys.size)

                for (rKey in orderedRowKeys) {
                    val rMeta = rowByKey[rKey] ?: continue
                    val rv = rMeta.viewProvider()
                    val rowHidden = rKey in cfg.hiddenSettingsRows
                    val matchesSearch = if (q.isEmpty()) true else {
                        rMeta.label.lowercase(Locale.ROOT).contains(q) ||
                            sec.title.lowercase(Locale.ROOT).contains(q) ||
                            collectTextInView(rv).contains(q)
                    }
                    if (matchesSearch) anyRowMatchesSearch = true
                    val showRow = if (q.isEmpty()) !rowHidden else matchesSearch
                    rv.visibility = if (showRow) View.VISIBLE else View.GONE
                    if (showRow) visibleRowViews.add(rv)
                }

                // Rebuild rows container cleanly with exact order & clean dividers only between visible rows
                val isBackupStack = (sec.key == "backup")
                val orderedAllRowViews = orderedRowKeys.mapNotNull { rowByKey[it]?.viewProvider() }
                rowsHost.removeAllViews()
                orderedAllRowViews.forEach { rv ->
                    (rv.parent as? ViewGroup)?.removeView(rv)
                    rowsHost.addView(rv)
                    if (!isBackupStack && rv.visibility == View.VISIBLE && rv !== visibleRowViews.lastOrNull()) {
                        val div = View(ctx).apply {
                            tag = "divider"
                            setBackgroundColor(theme.outlineSubtle)
                        }
                        rowsHost.addView(
                            div,
                            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (1 * dp).toInt().coerceAtLeast(1)).apply {
                                topMargin = (8 * dp).toInt()
                                bottomMargin = (8 * dp).toInt()
                            }
                        )
                    }
                }
            } else {
                // Single-card section (OEM Device Setup Guide)
                anyRowMatchesSearch = q.isEmpty() ||
                    sec.title.lowercase(Locale.ROOT).contains(q) ||
                    collectTextInView(secView).contains(q)
            }

            if (q.isNotEmpty()) {
                secView.visibility = if (anyRowMatchesSearch) View.VISIBLE else View.GONE
                bodyView.visibility = View.VISIBLE
                chevron.text = "▾"
            } else {
                val hasVisibleContent = sec.rows.isEmpty() || sec.rows.any { it.key !in cfg.hiddenSettingsRows }
                secView.visibility = if (secHiddenByUser || !hasVisibleContent) View.GONE else View.VISIBLE
                bodyView.visibility = if (secCollapsed) View.GONE else View.VISIBLE
                chevron.text = if (secCollapsed) "▸" else "▾"
            }
        }
    }

    private fun collectTextInView(v: View): String {
        val sb = StringBuilder()
        fun walk(node: View) {
            if (node is TextView) {
                val t = node.text?.toString()
                if (!t.isNullOrBlank()) {
                    sb.append(' ').append(t.lowercase(Locale.ROOT))
                }
            }
            if (node is ViewGroup) {
                for (i in 0 until node.childCount) walk(node.getChildAt(i))
            }
        }
        walk(v)
        return sb.toString()
    }

    private fun showCustomizeSettingsDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(ctx, cfg)
        val hiddenSecs = cfg.hiddenSettingsSections.size
        val hiddenRows = cfg.hiddenSettingsRows.size

        val options = listOf(
            StyledOptionItem(
                id = "sections",
                title = "Sections: Reorder, Show/Hide & Fold",
                subtitle = "$hiddenSecs hidden · ${cfg.collapsedSettingsSections.size} collapsed",
                description = "Move entire sections up/down, hide unused sections, or fold cards",
                topBadge = "7 SECS",
                topBadgeHighlight = true
            ),
            StyledOptionItem(
                id = "rows",
                title = "Options: Reorder & Show/Hide Items",
                subtitle = "$hiddenRows individual option(s) hidden",
                description = "Pick any section to reorder or hide individual toggles & tools",
                topBadge = "ALL ITEMS"
            ),
            StyledOptionItem(
                id = "expand_all",
                title = "Expand All Sections",
                description = "Unfold every collapsed Settings section",
                topBadge = "OPEN"
            ),
            StyledOptionItem(
                id = "collapse_all",
                title = "Collapse All Sections",
                description = "Compact accordion view — tap any header to open",
                topBadge = "FOLD"
            ),
            StyledOptionItem(
                id = "reset",
                title = "Reset Default Settings Layout",
                description = "Restore original order and make all sections & options visible",
                topBadge = "RESET"
            )
        )

        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "Customize Settings",
            subtitle = "ORDER · SHOW/HIDE · COLLAPSE",
            headerPill = "EDITOR",
            iconRes = R.drawable.ic_nav_settings,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Done",
            onApply = { chosen ->
                when (chosen.id) {
                    "sections" -> showSectionsLayoutEditorDialog()
                    "rows" -> showPickSectionForRowsEditorDialog()
                    "expand_all" -> {
                        app.configStore.update { it.copy(collapsedSettingsSections = emptySet()) }
                        Toast.makeText(ctx, "All sections expanded", Toast.LENGTH_SHORT).show()
                    }
                    "collapse_all" -> {
                        val allKeys = buildSettingsCatalog().map { it.key }.toSet()
                        app.configStore.update { it.copy(collapsedSettingsSections = allKeys) }
                        Toast.makeText(ctx, "All sections collapsed", Toast.LENGTH_SHORT).show()
                    }
                    "reset" -> {
                        app.configStore.update {
                            it.copy(
                                settingsSectionOrder = emptyList(),
                                hiddenSettingsSections = emptySet(),
                                collapsedSettingsSections = emptySet(),
                                hiddenSettingsRows = emptySet(),
                                settingsRowOrder = emptyMap()
                            )
                        }
                        Toast.makeText(ctx, "Settings layout restored to default", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        )
    }

    private fun showSectionsLayoutEditorDialog() {
        val ctx = requireContext()
        val dp = resources.displayMetrics.density
        val catalog = buildSettingsCatalog()
        val byKey = catalog.associateBy { it.key }
        val theme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)

        val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(ctx).apply { addView(listBox) }

        fun rebuild() {
            listBox.removeAllViews()
            val cur = app.configStore.current
            val order = resolvedSectionKeys(cur, catalog)
            order.forEachIndexed { idx, key ->
                val sec = byKey[key] ?: return@forEachIndexed
                val isHidden = key in cur.hiddenSettingsSections
                val isCollapsed = key in cur.collapsedSettingsSections

                val row = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding((10 * dp).toInt(), (9 * dp).toInt(), (10 * dp).toInt(), (9 * dp).toInt())
                    background = ThemeStyler.cardDrawable(ctx, theme)
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        bottomMargin = (7 * dp).toInt()
                    }
                }

                val tv = TextView(ctx).apply {
                    text = "${idx + 1}. ${sec.title}"
                    textSize = 12.5f
                    setTypeface(typeface, Typeface.BOLD)
                    setTextColor(if (isHidden) theme.textTertiary else theme.textPrimary)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }

                fun makeMiniPill(label: String, color: Int, enabled: Boolean = true, onClick: () -> Unit): TextView {
                    return TextView(ctx).apply {
                        text = label
                        textSize = 10f
                        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(if (enabled) color else theme.textTertiary)
                        gravity = Gravity.CENTER
                        isClickable = enabled
                        isFocusable = enabled
                        setPadding((8 * dp).toInt(), (5 * dp).toInt(), (8 * dp).toInt(), (5 * dp).toInt())
                        background = ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, color, if (enabled) 0.14f else 0.04f), if (enabled) color else theme.outlineSubtle)
                        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                            marginStart = (4 * dp).toInt()
                        }
                        if (enabled) setOnClickListener { onClick() }
                    }
                }

                row.addView(tv)
                row.addView(makeMiniPill("▲", theme.info, idx > 0) {
                    val m = order.toMutableList()
                    val tmp = m[idx - 1]; m[idx - 1] = m[idx]; m[idx] = tmp
                    app.configStore.update { it.copy(settingsSectionOrder = m) }
                    rebuild()
                })
                row.addView(makeMiniPill("▼", theme.info, idx < order.lastIndex) {
                    val m = order.toMutableList()
                    val tmp = m[idx + 1]; m[idx + 1] = m[idx]; m[idx] = tmp
                    app.configStore.update { it.copy(settingsSectionOrder = m) }
                    rebuild()
                })
                row.addView(makeMiniPill(if (isCollapsed) "FOLD" else "OPEN", theme.warning, !isHidden) {
                    app.configStore.update { c ->
                        val next = if (key in c.collapsedSettingsSections) c.collapsedSettingsSections - key else c.collapsedSettingsSections + key
                        c.copy(collapsedSettingsSections = next)
                    }
                    rebuild()
                })
                row.addView(makeMiniPill(if (isHidden) "HIDE" else "SHOW", if (isHidden) theme.danger else theme.accent) {
                    app.configStore.update { c ->
                        val next = if (key in c.hiddenSettingsSections) c.hiddenSettingsSections - key else c.hiddenSettingsSections + key
                        c.copy(hiddenSettingsSections = next)
                    }
                    rebuild()
                })

                listBox.addView(row)
            }
        }

        rebuild()
        NullShieldDialogBuilder(ctx)
            .setTitle("Settings Sections")
            .setBadge("REORDER")
            .setView(scroll)
            .setPositiveButton("Done", null)
            .show()
    }

    private fun showPickSectionForRowsEditorDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(ctx, cfg)
        val catalog = buildSettingsCatalog().filter { it.rows.isNotEmpty() }
        val options = catalog.map { sec ->
            val hiddenCnt = sec.rows.count { it.key in cfg.hiddenSettingsRows }
            StyledOptionItem(
                id = sec.key,
                title = sec.title,
                subtitle = "${sec.rows.size - hiddenCnt}/${sec.rows.size} visible",
                description = "Tap to reorder or show/hide options in ${sec.title}",
                topBadge = "${sec.rows.size} ITEMS",
                topBadgeHighlight = hiddenCnt > 0
            )
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "Edit Section Options",
            subtitle = "CHOOSE A SECTION TO CUSTOMIZE",
            iconRes = R.drawable.ic_nav_settings,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Back",
            onApply = { chosen ->
                val sec = catalog.firstOrNull { it.key == chosen.id } ?: return@showSingleChoice
                showSectionRowsEditorDialog(sec)
            }
        )
    }

    private fun showSectionRowsEditorDialog(sec: SettingsSectionMeta) {
        val ctx = requireContext()
        val dp = resources.displayMetrics.density
        val byKey = sec.rows.associateBy { it.key }
        val theme = AppThemeCatalog.resolveEffective(ctx, app.configStore.current)

        val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(ctx).apply {
            addView(listBox)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                (resources.displayMetrics.heightPixels * 0.50f).toInt()
            )
        }

        fun rebuild() {
            listBox.removeAllViews()
            val cur = app.configStore.current
            val order = resolvedRowKeys(cur, sec)
            order.forEachIndexed { idx, rKey ->
                val rMeta = byKey[rKey] ?: return@forEachIndexed
                val isHidden = rKey in cur.hiddenSettingsRows

                val row = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding((10 * dp).toInt(), (8 * dp).toInt(), (10 * dp).toInt(), (8 * dp).toInt())
                    background = ThemeStyler.cardDrawable(ctx, theme)
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                        bottomMargin = (6 * dp).toInt()
                    }
                }

                val tv = TextView(ctx).apply {
                    text = rMeta.label
                    textSize = 12f
                    setTypeface(typeface, Typeface.BOLD)
                    setTextColor(if (isHidden) theme.textTertiary else theme.textPrimary)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }

                fun makeMiniPill(label: String, color: Int, enabled: Boolean = true, onClick: () -> Unit): TextView {
                    return TextView(ctx).apply {
                        text = label
                        textSize = 10f
                        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(if (enabled) color else theme.textTertiary)
                        gravity = Gravity.CENTER
                        isClickable = enabled
                        isFocusable = enabled
                        setPadding((8 * dp).toInt(), (5 * dp).toInt(), (8 * dp).toInt(), (5 * dp).toInt())
                        background = ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, color, if (enabled) 0.14f else 0.04f), if (enabled) color else theme.outlineSubtle)
                        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                            marginStart = (4 * dp).toInt()
                        }
                        if (enabled) setOnClickListener { onClick() }
                    }
                }

                row.addView(tv)
                row.addView(makeMiniPill("▲", theme.info, idx > 0) {
                    val m = order.toMutableList()
                    val tmp = m[idx - 1]; m[idx - 1] = m[idx]; m[idx] = tmp
                    app.configStore.update { c ->
                        val nextMap = c.settingsRowOrder.toMutableMap()
                        nextMap[sec.key] = m
                        c.copy(settingsRowOrder = nextMap)
                    }
                    rebuild()
                })
                row.addView(makeMiniPill("▼", theme.info, idx < order.lastIndex) {
                    val m = order.toMutableList()
                    val tmp = m[idx + 1]; m[idx + 1] = m[idx]; m[idx] = tmp
                    app.configStore.update { c ->
                        val nextMap = c.settingsRowOrder.toMutableMap()
                        nextMap[sec.key] = m
                        c.copy(settingsRowOrder = nextMap)
                    }
                    rebuild()
                })
                row.addView(makeMiniPill(if (isHidden) "HIDE" else "SHOW", if (isHidden) theme.danger else theme.accent) {
                    app.configStore.update { c ->
                        val next = if (rKey in c.hiddenSettingsRows) c.hiddenSettingsRows - rKey else c.hiddenSettingsRows + rKey
                        c.copy(hiddenSettingsRows = next)
                    }
                    rebuild()
                })
                listBox.addView(row)
            }
        }

        rebuild()
        NullShieldDialogBuilder(ctx)
            .setTitle(sec.title)
            .setBadge("${sec.rows.size} OPTIONS")
            .setView(scroll)
            .setNeutralButton("Show All") { _, _ ->
                val keys = sec.rows.map { it.key }.toSet()
                app.configStore.update { it.copy(hiddenSettingsRows = it.hiddenSettingsRows - keys) }
            }
            .setPositiveButton("Done", null)
            .show()
    }

    override fun onDestroyView() {
        _binding?.previewPowerButtonStyle?.stopAnim()
        lastThemeId = ""
        super.onDestroyView()
        _binding = null
    }
}
