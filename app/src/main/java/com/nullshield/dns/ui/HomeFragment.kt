package com.nullshield.dns.ui

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.format.DateUtils
import android.view.HapticFeedbackConstants
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AccentColor
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.data.FilterProfile
import com.nullshield.dns.data.RetryStormAlert
import com.nullshield.dns.data.StatsSnapshot
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.databinding.FragmentHomeBinding
import com.nullshield.dns.databinding.ItemRecentBlockedBinding
import com.nullshield.dns.databinding.ItemTopCounterBinding
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeSnapshot
import com.nullshield.dns.vpn.RuntimeState
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class HomeFragment : Fragment() {

    private var _binding: FragmentHomeBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private val numFmt = NumberFormat.getIntegerInstance(Locale.US)
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private var pulseAnimator: AnimatorSet? = null
    private var showInsightApps = false
    private var showChart7d = false
    private var currentStormApp: RetryStormAlert? = null

    private var lastRecentSignature: String = ""
    private var lastInsightsSignature: String = ""
    private var windowFocusListener: ViewTreeObserver.OnWindowFocusChangeListener? = null

    private val batteryOptLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            app.configStore.update { it.copy(batteryBannerDismissed = true) }
        }
        updateBatterySetupCard()
        viewLifecycleOwner.lifecycleScope.launch {
            delay(350L)
            if (_binding != null) updateBatterySetupCard()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentHomeBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.tvProfileBadge.setOnClickListener {
            showQuickProfileDialog()
        }

        binding.powerButtonContainer.setOnClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
            handlePowerButtonClick()
        }

        binding.btnPause5.setOnClickListener { NullShieldVpnService.pause(requireContext(), 5) }
        binding.btnPause15.setOnClickListener { NullShieldVpnService.pause(requireContext(), 15) }
        binding.btnPause60.setOnClickListener { NullShieldVpnService.pause(requireContext(), 60) }
        binding.btnResumeNow.setOnClickListener { NullShieldVpnService.resume(requireContext()) }

        binding.btnOpenNetworkSettings.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            }
        }

        binding.btnDisableBatteryOptHome.setOnClickListener {
            requestBatteryExemptionFromHome()
        }

        binding.btnDismissBatteryCard.setOnClickListener {
            app.configStore.update { it.copy(batteryBannerDismissed = true) }
            binding.cardBatterySetup.visibility = View.GONE
        }

        val focusListener = ViewTreeObserver.OnWindowFocusChangeListener { hasFocus ->
            if (hasFocus && _binding != null) {
                updateBatterySetupCard()
            }
        }
        windowFocusListener = focusListener
        binding.root.viewTreeObserver.addOnWindowFocusChangeListener(focusListener)

        binding.btnStormBlockApp.setOnClickListener {
            val alert = currentStormApp ?: return@setOnClickListener
            app.configStore.setAppPolicy(alert.appPackage, AppDnsPolicy.BLOCK_ALL)
            app.activityLog.dismissRetryStormAlert(alert.appPackage)
            Toast.makeText(requireContext(), "${alert.appLabel}: DNS Kill-Switch enabled", Toast.LENGTH_SHORT).show()
        }

        binding.btnStormDismiss.setOnClickListener {
            val alert = currentStormApp ?: return@setOnClickListener
            app.activityLog.dismissRetryStormAlert(alert.appPackage)
        }

        binding.btnChart24h.setOnClickListener {
            showChart7d = false
            renderChart(app.activityLog.stats.value, app.configStore.current.accentColor)
        }

        binding.btnChart7d.setOnClickListener {
            showChart7d = true
            renderChart(app.activityLog.stats.value, app.configStore.current.accentColor)
        }

        binding.cardActiveDns.setOnClickListener {
            (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_SETTINGS)
        }

        binding.btnQuickSyncHome.setOnClickListener {
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = false)
            }
        }

        binding.btnInsightsDomains.setOnClickListener {
            showInsightApps = false
            renderInsights(app.activityLog.stats.value, app.configStore.current.accentColor)
        }

        binding.btnInsightsApps.setOnClickListener {
            showInsightApps = true
            renderInsights(app.activityLog.stats.value, app.configStore.current.accentColor)
        }

        binding.btnViewAllLogs.setOnClickListener {
            (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_LOGS)
        }

        updateBatterySetupCard()
        observeAll()
    }

    override fun onResume() {
        super.onResume()
        RuntimeState.refreshSystemNetworkFlags(requireContext())
        app.activityLog.forceRefreshFlows()
        updateBatterySetupCard()
    }

    private fun updateBatterySetupCard() {
        val ctx = context ?: return
        val b = _binding ?: return
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val unrestricted = pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true
        val dismissed = app.configStore.current.batteryBannerDismissed
        if (unrestricted && !dismissed) {
            app.configStore.update { it.copy(batteryBannerDismissed = true) }
        }
        b.cardBatterySetup.visibility = if (unrestricted || dismissed) View.GONE else View.VISIBLE
    }

    private fun requestBatteryExemptionFromHome() {
        val ctx = requireContext()
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        if (pm?.isIgnoringBatteryOptimizations(ctx.packageName) == true) {
            app.configStore.update { it.copy(batteryBannerDismissed = true) }
            updateBatterySetupCard()
            return
        }
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${ctx.packageName}")
            }
            batteryOptLauncher.launch(intent)
        } catch (_: Exception) {
            try {
                batteryOptLauncher.launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                try {
                    batteryOptLauncher.launch(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.parse("package:${ctx.packageName}")
                        }
                    )
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun showQuickProfileDialog() {
        val ctx = requireContext()
        val current = app.configStore.current.profile
        val options = arrayOf(
            "Light (StevenBlack + Peter Lowe)",
            "Balanced (HaGeZi Normal + Threat Intel + Xiaomi)",
            "Strict (HaGeZi Pro + Threat Intel + OISD Big + AdGuard)",
            "Manage Custom Lists (Open Filters)…"
        )
        val selectedIdx = when (current) {
            FilterProfile.LIGHT -> 0
            FilterProfile.BALANCED -> 1
            FilterProfile.STRICT -> 2
            FilterProfile.CUSTOM -> 3
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Filter Profile")
            .setSingleChoiceItems(options, selectedIdx) { dialog, which ->
                dialog.dismiss()
                when (which) {
                    0 -> switchProfile(FilterProfile.LIGHT)
                    1 -> switchProfile(FilterProfile.BALANCED)
                    2 -> switchProfile(FilterProfile.STRICT)
                    3 -> (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_FILTERS)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun switchProfile(profile: FilterProfile) {
        if (app.configStore.current.profile == profile) return
        app.configStore.applyProfile(profile)
        Toast.makeText(requireContext(), "Profile: ${profile.name} — syncing lists…", Toast.LENGTH_SHORT).show()
        app.appScope.launch {
            app.listSyncManager.syncAll(forceRecompile = false)
        }
    }

    private fun handlePowerButtonClick() {
        when (RuntimeState.current.vpnStatus) {
            VpnStatus.ACTIVE -> NullShieldVpnService.stop(requireContext())
            VpnStatus.PAUSED -> NullShieldVpnService.resume(requireContext())
            VpnStatus.INACTIVE -> (activity as? MainActivity)?.requestStartVpn()
        }
    }

    private fun observeAll() {
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    RuntimeState.state.collect { rt ->
                        renderHeroAndWarnings(rt, app.configStore.current)
                    }
                }
                launch {
                    app.configStore.config.collect { cfg ->
                        renderConfig(cfg)
                        renderHeroAndWarnings(RuntimeState.current, cfg)
                        renderChart(app.activityLog.stats.value, cfg.accentColor)
                        renderInsights(app.activityLog.stats.value, cfg.accentColor)
                    }
                }
                launch {
                    app.activityLog.stats.collect { st ->
                        val cfg = app.configStore.current
                        binding.tvBlockedToday.text = numFmt.format(st.blockedToday)
                        binding.tvTotalQueries.text = numFmt.format(st.totalQueriesToday)
                        binding.tvBlockedWeek.text = "7d: ${numFmt.format(st.blockedWeek)} (~${formatBytes(st.estimatedDataSavedWeekBytes)})"
                        binding.tvTotalWeek.text = "7d: ${numFmt.format(st.totalQueriesWeek)}"
                        binding.tvBlockRatePercent.text = String.format(Locale.US, "%.1f%%", st.blockRatePercent)
                        binding.pbBlockRate.progress = (st.blockRatePercent * 10.0).toInt().coerceIn(0, 1000)
                        binding.tvCacheHitRate.text = String.format(Locale.US, "%.1f%%", st.cacheHitPercent)

                        val rulesCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
                        binding.tvBlockRateSub.text =
                            "${numFmt.format(rulesCount)} rules · ~${formatBytes(st.estimatedDataSavedTodayBytes)} saved"

                        renderChart(st, cfg.accentColor)
                        renderRetryStorm(st.retryStormAlert)
                        updateDnsSubMeta(cfg, st.lastLatencyMs)
                        renderInsights(st, cfg.accentColor)
                    }
                }
                launch {
                    app.activityLog.entries.collect { entries ->
                        renderRecentBlocked(entries, app.configStore.current.accentColor)
                    }
                }
                launch {
                    app.listSyncManager.syncState.collect { sync ->
                        binding.btnQuickSyncHome.isEnabled = !sync.isSyncing
                        binding.btnQuickSyncHome.text = if (sync.isSyncing) "SYNC…" else "SYNC"
                        if (sync.isSyncing && sync.progressText.isNotBlank()) {
                            binding.tvLastSync.text = sync.progressText
                        } else if (!sync.isSyncing && app.configStore.current.lastGlobalSyncMs > 0L) {
                            binding.tvLastSync.text = DateUtils.getRelativeTimeSpanString(
                                app.configStore.current.lastGlobalSyncMs,
                                System.currentTimeMillis(),
                                DateUtils.MINUTE_IN_MILLIS
                            )
                        }
                    }
                }
                launch {
                    while (isActive) {
                        val rt = RuntimeState.current
                        if (rt.vpnStatus == VpnStatus.PAUSED && rt.pauseUntilMs > 0L) {
                            val remainSec = ((rt.pauseUntilMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
                            binding.tvStatusSubtitle.text = String.format(
                                Locale.US,
                                "Pass-through active · Auto-resumes in %02d:%02d",
                                remainSec / 60L,
                                remainSec % 60L
                            )
                        }
                        delay(1000L)
                    }
                }
            }
        }
    }

    private fun renderConfig(cfg: AppConfig) {
        val accent = cfg.accentColor
        binding.tvProfileBadge.text = "${cfg.profile.name} ▾"
        binding.tvProfileBadge.setTextColor(accent.primaryHex)

        val rulesCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        binding.tvActiveRules.text = numFmt.format(rulesCount)
        val savedToday = formatBytes(app.activityLog.stats.value.estimatedDataSavedTodayBytes)
        binding.tvBlockRateSub.text = "${numFmt.format(rulesCount)} rules · ~$savedToday saved"
        binding.tvLastSync.text = if (cfg.lastGlobalSyncMs > 0L) {
            DateUtils.getRelativeTimeSpanString(
                cfg.lastGlobalSyncMs,
                System.currentTimeMillis(),
                DateUtils.MINUTE_IN_MILLIS
            )
        } else {
            "Not synced yet"
        }

        binding.tvUpstreamSummary.text = UpstreamPresets.resolve(cfg).name
        updateDnsSubMeta(cfg, app.activityLog.stats.value.lastLatencyMs)

        binding.cardBlockRate.visibility = if (cfg.showHomeBlockRate) View.VISIBLE else View.GONE
        binding.cardHourlyChart.visibility = if (cfg.showHomeChart24h) View.VISIBLE else View.GONE
        binding.cardActiveDns.visibility = if (cfg.showHomeActiveDns) View.VISIBLE else View.GONE
        binding.cardTopInsights.visibility = if (cfg.showHomeTopInsights) View.VISIBLE else View.GONE
        binding.cardRecentBlocked.visibility = if (cfg.showHomeRecentBlocked) View.VISIBLE else View.GONE
        updateBatterySetupCard()

        binding.ivBlockRateShield.setColorFilter(accent.primaryHex)
        binding.pbBlockRate.progressTintList = ColorStateList.valueOf(accent.primaryHex)
        binding.btnViewAllLogs.setTextColor(accent.primaryHex)
        binding.btnResumeNow.setTextColor(accent.primaryHex)
        binding.btnResumeNow.strokeColor = ColorStateList.valueOf(accent.primaryHex)
    }

    private fun renderChart(st: StatsSnapshot, accent: AccentColor) {
        val muted = ContextCompat.getColor(requireContext(), R.color.ba_text_secondary)
        binding.btnChart24h.setTextColor(if (!showChart7d) accent.primaryHex else muted)
        binding.btnChart7d.setTextColor(if (showChart7d) accent.primaryHex else muted)
        if (showChart7d) {
            binding.hourlyChart.setDailyData(st.dailyTrend7d, accent.primaryHex)
        } else {
            binding.hourlyChart.setData(st.hourlyBlocked, st.hourlyAllowed, accent.primaryHex)
        }
    }

    private fun renderRetryStorm(alert: RetryStormAlert?) {
        currentStormApp = alert
        if (alert == null) {
            binding.cardRetryStorm.visibility = View.GONE
            return
        }
        binding.cardRetryStorm.visibility = View.VISIBLE
        binding.tvRetryStormDesc.text =
            "${alert.appLabel} fired ${alert.countPerMinute} blocked DNS retries in the last minute. Block its DNS or switch Block Mode to save battery."
    }

    private fun updateDnsSubMeta(cfg: AppConfig, lastLatencyMs: Long) {
        val modeStr = if (cfg.blockMode == BlockMode.ZERO_IP) "0.0.0.0" else "NXDOMAIN"
        val fb = UpstreamPresets.resolveFallback(cfg)?.shortName
        val fbPart = if (fb != null) " · FB: $fb" else ""
        binding.tvDnsSubMeta.text = if (lastLatencyMs > 0) {
            "${lastLatencyMs}ms · $modeStr$fbPart"
        } else {
            "Block: $modeStr$fbPart"
        }
    }

    private fun renderHeroAndWarnings(rt: RuntimeSnapshot, cfg: AppConfig) {
        val ctx = requireContext()
        val accent = cfg.accentColor
        val danger = ContextCompat.getColor(ctx, R.color.ba_danger)
        val orange = ContextCompat.getColor(ctx, R.color.ba_orange)
        val blue = ContextCompat.getColor(ctx, R.color.ba_blue)
        val surface = ContextCompat.getColor(ctx, R.color.ba_surface)

        binding.cardPrivateDnsWarning.visibility = if (rt.privateDnsActive) View.VISIBLE else View.GONE
        binding.cardCaptivePortal.visibility = if (rt.captivePortalDetected) View.VISIBLE else View.GONE

        val showTrusted = cfg.trustedWifiEnabled && rt.trustedWifiBypass && rt.vpnStatus == VpnStatus.ACTIVE
        binding.cardTrustedWifiBanner.visibility = if (showTrusted) View.VISIBLE else View.GONE
        if (showTrusted) {
            binding.tvTrustedWifiBannerDesc.text =
                "Connected to '${rt.currentWifiSsid}'. Filtering is auto-paused and will resume automatically when you leave this Wi-Fi."
        }

        val ringColor: Int
        val pulseAlpha: Float

        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                if (showTrusted) {
                    ringColor = blue
                    pulseAlpha = 0.18f
                    binding.tvStatusHeader.text = "Trusted Wi-Fi"
                    binding.tvStatusHeader.setTextColor(blue)
                    binding.tvStatusSubtitle.text = "Auto-paused on ${rt.currentWifiSsid}"
                    binding.rowPauseControls.visibility = View.GONE
                    binding.btnResumeNow.visibility = View.GONE
                    stopPulseAnimation()
                } else {
                    ringColor = accent.primaryHex
                    pulseAlpha = 0.24f
                    binding.tvStatusHeader.setText(R.string.status_protected)
                    binding.tvStatusHeader.setTextColor(accent.primaryHex)
                    binding.tvStatusSubtitle.text = if (app.domainEngine.isScheduleActiveNow()) {
                        "DNS-only tunnel · Focus Schedule active"
                    } else {
                        getString(R.string.subtitle_vpn_active)
                    }
                    binding.rowPauseControls.visibility = View.VISIBLE
                    binding.btnResumeNow.visibility = View.GONE
                    startPulseAnimation()
                }
            }
            VpnStatus.PAUSED -> {
                ringColor = orange
                pulseAlpha = 0.16f
                binding.tvStatusHeader.setText(R.string.status_paused)
                binding.tvStatusHeader.setTextColor(orange)
                binding.rowPauseControls.visibility = View.GONE
                binding.btnResumeNow.visibility = View.VISIBLE
                stopPulseAnimation()
            }
            VpnStatus.INACTIVE -> {
                ringColor = danger
                pulseAlpha = 0.14f
                binding.tvStatusHeader.setText(R.string.status_unprotected)
                binding.tvStatusHeader.setTextColor(danger)
                binding.tvStatusSubtitle.setText(R.string.subtitle_inactive)
                binding.rowPauseControls.visibility = View.GONE
                binding.btnResumeNow.visibility = View.GONE
                stopPulseAnimation()
            }
        }

        val dp = resources.displayMetrics.density
        binding.viewPowerCore.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(surface)
            setStroke((3f * dp).toInt(), ringColor)
        }
        binding.ivPowerIcon.setColorFilter(ringColor)

        val alphaInt = (pulseAlpha * 255).toInt().coerceIn(0, 255)
        val glowColor = Color.argb(alphaInt, Color.red(ringColor), Color.green(ringColor), Color.blue(ringColor))
        binding.viewPowerPulse.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(glowColor)
        }
    }

    private fun renderInsights(st: StatsSnapshot, accent: AccentColor) {
        val ctx = requireContext()
        val muted = ContextCompat.getColor(ctx, R.color.ba_text_secondary)
        binding.btnInsightsDomains.setTextColor(if (!showInsightApps) accent.primaryHex else muted)
        binding.btnInsightsApps.setTextColor(if (showInsightApps) accent.primaryHex else muted)

        val items = if (showInsightApps) st.topTrackerApps else st.topBlockedDomains
        val sig = "$showInsightApps|${accent.name}|" + items.joinToString(",") { "${it.key}:${it.count}" }
        if (sig == lastInsightsSignature) return
        lastInsightsSignature = sig

        binding.containerTopInsights.removeAllViews()
        if (items.isEmpty()) {
            binding.tvEmptyInsights.visibility = View.VISIBLE
            binding.tvEmptyInsights.text = if (showInsightApps) {
                "No tracker apps recorded yet. Per-app attribution works on Android 10+."
            } else {
                "Top blocked domains will appear here as traffic flows."
            }
            return
        }

        binding.tvEmptyInsights.visibility = View.GONE
        val maxCount = items.first().count.coerceAtLeast(1L)
        val inflater = LayoutInflater.from(ctx)

        for (item in items) {
            val row = ItemTopCounterBinding.inflate(inflater, binding.containerTopInsights, false)
            row.tvTopLabel.text = item.label
            row.tvTopCount.text = numFmt.format(item.count)
            row.pbTopShare.progress = ((item.count * 100L) / maxCount).toInt().coerceIn(4, 100)
            row.root.setOnClickListener {
                if (!showInsightApps) {
                    DomainTesterDialog.show(ctx, app, item.key)
                } else {
                    (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_LOGS)
                }
            }
            binding.containerTopInsights.addView(row.root)
        }
    }

    private fun startPulseAnimation() {
        if (pulseAnimator?.isRunning == true) return
        val sx = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.SCALE_X, 0.92f, 1.12f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        val sy = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.SCALE_Y, 0.92f, 1.12f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        val al = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.ALPHA, 0.35f, 0.95f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        pulseAnimator = AnimatorSet().apply {
            interpolator = AccelerateDecelerateInterpolator()
            playTogether(sx, sy, al)
            start()
        }
    }

    private fun stopPulseAnimation() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        binding.viewPowerPulse.scaleX = 1f
        binding.viewPowerPulse.scaleY = 1f
        binding.viewPowerPulse.alpha = 0.6f
    }

    private fun renderRecentBlocked(entries: List<DnsLogEntry>, accent: AccentColor) {
        val recent = entries.asSequence()
            .filter { it.action == DnsAction.BLOCKED }
            .take(5)
            .toList()

        val sig = "${accent.name}|" + recent.joinToString(",") { "${it.id}" }
        if (sig == lastRecentSignature) return
        lastRecentSignature = sig

        binding.containerRecentBlocked.removeAllViews()
        if (recent.isEmpty()) {
            binding.tvEmptyRecentBlocked.visibility = View.VISIBLE
            return
        }
        binding.tvEmptyRecentBlocked.visibility = View.GONE

        val inflater = LayoutInflater.from(requireContext())
        for (entry in recent) {
            val row = ItemRecentBlockedBinding.inflate(inflater, binding.containerRecentBlocked, false)
            row.tvRecentDomain.text = entry.domain
            val ts = timeFmt.format(Date(entry.timestampMs))
            val appPart = if (entry.appLabel.isNotBlank()) " · ${entry.appLabel}" else ""
            row.tvRecentMeta.text = "$ts$appPart · ${entry.queryType} · ${entry.reason.name}"
            row.btnRecentAllow.setTextColor(accent.primaryHex)
            row.btnRecentAllow.setOnClickListener {
                app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                Toast.makeText(requireContext(), "Allowed: ${entry.domain}", Toast.LENGTH_SHORT).show()
            }
            row.root.setOnClickListener {
                val opts = arrayOf(
                    "Temporary allow 5 min",
                    "Temporary allow 15 min",
                    "Temporary allow 60 min",
                    "Allow permanently (Whitelist)",
                    "Test rule"
                )
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle(entry.domain)
                    .setItems(opts) { _, which ->
                        when (which) {
                            0 -> {
                                app.domainEngine.addTemporaryAllow(entry.domain, 5)
                                app.dnsCache.clear()
                                Toast.makeText(requireContext(), "Allowed for 5m: ${entry.domain}", Toast.LENGTH_SHORT).show()
                            }
                            1 -> {
                                app.domainEngine.addTemporaryAllow(entry.domain, 15)
                                app.dnsCache.clear()
                                Toast.makeText(requireContext(), "Allowed for 15m: ${entry.domain}", Toast.LENGTH_SHORT).show()
                            }
                            2 -> {
                                app.domainEngine.addTemporaryAllow(entry.domain, 60)
                                app.dnsCache.clear()
                                Toast.makeText(requireContext(), "Allowed for 60m: ${entry.domain}", Toast.LENGTH_SHORT).show()
                            }
                            3 -> {
                                app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                                Toast.makeText(requireContext(), "Whitelisted: ${entry.domain}", Toast.LENGTH_SHORT).show()
                            }
                            4 -> DomainTesterDialog.show(requireContext(), app, entry.domain)
                        }
                    }
                    .show()
            }
            binding.containerRecentBlocked.addView(row.root)
        }
    }

    private fun formatBytes(bytes: Long): String {
        val kb = bytes / 1024.0
        return when {
            kb < 1024.0 -> String.format(Locale.US, "%.0f KB", kb)
            kb < 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB", kb / 1024.0)
            else -> String.format(Locale.US, "%.2f GB", kb / (1024.0 * 1024.0))
        }
    }

    override fun onDestroyView() {
        windowFocusListener?.let { l ->
            if (_binding?.root?.viewTreeObserver?.isAlive == true) {
                _binding?.root?.viewTreeObserver?.removeOnWindowFocusChangeListener(l)
            }
        }
        windowFocusListener = null
        stopPulseAnimation()
        lastRecentSignature = ""
        lastInsightsSignature = ""
        super.onDestroyView()
        _binding = null
    }
}
