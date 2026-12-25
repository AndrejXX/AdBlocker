package com.nullshield.dns.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.format.DateUtils
import android.view.HapticFeedbackConstants
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.DiffUtil
import android.view.MotionEvent
import android.annotation.SuppressLint
import android.view.ViewTreeObserver
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.graphics.ColorUtils
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.FilterProfile
import android.widget.EditText
import com.nullshield.dns.data.QuickBlockCatalog
import com.nullshield.dns.data.RetryStormAlert
import com.nullshield.dns.data.RuleMatchType
import com.nullshield.dns.data.StatsSnapshot
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.databinding.FragmentHomeBinding
import com.nullshield.dns.databinding.ItemRecentBlockedBinding
import com.nullshield.dns.databinding.ItemTopCounterBinding
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.HeroStyle
import com.nullshield.dns.ui.theme.ThemeStyler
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

    private var showInsightApps = false
    private var chartRangeMode = 0 // 0=24H, 1=7D, 2=30D
    private var currentStormApp: RetryStormAlert? = null

    private var lastThemeId: String = ""
    private var lastRecentSignature: String = ""
    private var lastCountdownRenderKey: String = ""
    private lateinit var recentBlockedAdapter: RecentBlockedAdapter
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

        binding.tvProfileBadge.setOnClickListener { showQuickProfileDialog() }

        val powerClick = View.OnClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
            handlePowerButtonClick()
        }
        binding.powerShieldView.setOnClickListener(powerClick)
        binding.powerShieldBento.setOnClickListener(powerClick)

        val powerLongClick = View.OnLongClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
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
            true
        }
        binding.powerShieldView.setOnLongClickListener(powerLongClick)
        binding.powerShieldBento.setOnLongClickListener(powerLongClick)

        // All 5 Stat Cards clickable (Hybrid: Block Rate/Blocked/Total -> Filtered Logs; Cache Hit & Active Rules -> Live Popups)
        binding.cardBlockRate.setOnClickListener {
            (activity as? MainActivity)?.navigateToLogs(blockedOnly = true)
        }
        binding.cardBlockedToday.setOnClickListener {
            (activity as? MainActivity)?.navigateToLogs(blockedOnly = true)
        }
        binding.cardTotalQueries.setOnClickListener {
            (activity as? MainActivity)?.navigateToLogs(blockedOnly = false)
        }
        binding.cardCacheHit.setOnClickListener {
            showLiveRamCacheDialog()
        }
        binding.cardActiveRules.setOnClickListener {
            showActiveRulesPopupDialog()
        }

        binding.btnRefreshHome.setOnClickListener {
            RuntimeState.refreshSystemNetworkFlags(requireContext())
            app.activityLog.forceRefreshFlows()
            renderHeroAndWarnings(RuntimeState.current, app.configStore.current)
            Toast.makeText(requireContext(), "Dashboard refreshed", Toast.LENGTH_SHORT).show()
        }
        binding.btnPauseMenu.setOnClickListener { showCustomPauseDialog() }
        binding.btnExtendPause5.setOnClickListener {
            NullShieldVpnService.extendPause(requireContext(), 5)
            Toast.makeText(requireContext(), "Pause extended by +5 minutes", Toast.LENGTH_SHORT).show()
        }
        binding.btnSafeMode10.setOnClickListener {
            if (RuntimeState.current.vpnStatus == VpnStatus.ACTIVE) {
                NullShieldVpnService.startSafeMode(requireContext(), 10)
                Toast.makeText(requireContext(), "Safe Mode ON (Light for 10m)", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(requireContext(), "Enable protection first to use Safe Mode", Toast.LENGTH_SHORT).show()
            }
        }
        binding.btnExitSafeMode.setOnClickListener {
            NullShieldVpnService.exitSafeMode(requireContext())
            showSafeModePassedDomainsDialog()
        }
        binding.btnStayOff.setOnClickListener {
            app.cancelUnprotectedAutoProtect()
            Toast.makeText(requireContext(), "Auto-protect timer cancelled", Toast.LENGTH_SHORT).show()
        }
        binding.btnWhatBroke.setOnClickListener { showWhatBrokeWizardDialog() }
        binding.helpHomeAssist.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.HOME_ASSIST_TITLE, HelpDialog.HOME_ASSIST_MSG) }
        binding.helpWeeklyDigest.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.WEEKLY_DIGEST_TITLE, HelpDialog.WEEKLY_DIGEST_MSG) }
        binding.cardWeeklyDigest.setOnClickListener { showWeeklyDigestAndScreenOffDialog() }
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
            chartRangeMode = 0
            renderChart(app.activityLog.stats.value, activeTheme())
        }

        binding.btnChart7d.setOnClickListener {
            chartRangeMode = 1
            renderChart(app.activityLog.stats.value, activeTheme())
        }

        binding.btnChart30d.setOnClickListener {
            chartRangeMode = 2
            renderChart(app.activityLog.stats.value, activeTheme())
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
            renderInsights(app.activityLog.stats.value, activeTheme())
        }

        binding.btnInsightsApps.setOnClickListener {
            showInsightApps = true
            renderInsights(app.activityLog.stats.value, activeTheme())
        }

        binding.btnRefreshTopInsights.setOnClickListener {
            app.activityLog.forceRefreshFlows()
            lastInsightsSignature = ""
            renderInsights(app.activityLog.stats.value, activeTheme())
            Toast.makeText(requireContext(), "Top insights refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearTopInsights.setOnClickListener {
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear Top Insights?")
                .setMessage("Reset today's counters, 7-day history, and Top Domains / Apps statistics?")
                .setPositiveButton("Clear") { _, _ ->
                    app.activityLog.resetStats()
                    lastInsightsSignature = ""
                    com.nullshield.dns.widget.NullShieldWidgetProvider.refreshAll(requireContext())
                    Toast.makeText(requireContext(), "Top insights cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        recentBlockedAdapter = RecentBlockedAdapter(
            themeProvider = { activeTheme() },
            timeFmt = timeFmt,
            onAllow = { entry ->
                app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = false)
                Toast.makeText(requireContext(), "Allowed: ${entry.domain}", Toast.LENGTH_SHORT).show()
            },
            onRowClick = { entry -> showRecentBlockedEntryDialog(entry) }
        )
        binding.rvRecentBlocked.layoutManager = LinearLayoutManager(requireContext())
        binding.rvRecentBlocked.itemAnimator = null
        binding.rvRecentBlocked.adapter = recentBlockedAdapter
        setupRecentBlockedNestedScroll()

        binding.btnRefreshRecentBlocked.setOnClickListener {
            app.activityLog.forceRefreshFlows()
            lastRecentSignature = ""
        lastCountdownRenderKey = ""
            renderRecentBlocked(app.activityLog.todayBlockedEntries.value, activeTheme())
            Toast.makeText(requireContext(), "Recent blocked refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearRecentBlocked.setOnClickListener {
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear Recent Blocked?")
                .setMessage("Clear all entries from the active DNS activity log?")
                .setPositiveButton("Clear") { _, _ ->
                    app.activityLog.clearLog()
                    lastRecentSignature = ""
        lastCountdownRenderKey = ""
                    Toast.makeText(requireContext(), "DNS log cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.btnViewAllLogs.setOnClickListener {
            (activity as? MainActivity)?.navigateToLogs(blockedOnly = false)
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

    private fun activeTheme(): AppThemeSpec = AppThemeCatalog.resolveEffective(requireContext(), app.configStore.current)

    private fun renderLatencySparkline(st: StatsSnapshot, theme: AppThemeSpec) {
        val hist = st.latencyHistory
        binding.latencySparklineView.setSamples(hist, theme)
        if (hist.isEmpty()) {
            binding.tvLatencyStats.text = "-- ms avg"
        } else {
            val avg = hist.average().toLong()
            val minV = hist.minOrNull() ?: 0L
            val maxV = hist.maxOrNull() ?: 0L
            binding.tvLatencyStats.text = "avg ${avg}ms · min ${minV} · max ${maxV}"
        }
    }

    private fun showLiveRamCacheDialog() {
        val ctx = requireContext()
        val entries = app.dnsCache.snapshotEntries(limit = 150)
        val totalCached = app.dnsCache.size()
        val hitRate = String.format(Locale.US, "%.1f%%", app.activityLog.stats.value.cacheHitPercent)
        if (entries.isEmpty()) {
            NullShieldDialogBuilder(ctx)
                .setTitle("RAM DNS Cache (0 entries)")
                .setMessage("No cached DNS records yet. Hit rate: $hitRate")
                .setNeutralButton("Refresh") { _, _ -> showLiveRamCacheDialog() }
                .setPositiveButton("Close", null)
                .show()
            return
        }
        val options = mutableListOf(
            StyledOptionItem(
                id = "__refresh_cache__",
                title = "Refresh RAM Cache",
                description = "Reload live cached domains and remaining TTL",
                topBadge = "REFRESH",
                isActionRow = true,
                actionIconRes = R.drawable.ic_refresh
            ),
            StyledOptionItem(
                id = "__clear_cache__",
                title = "Clear Entire RAM Cache",
                description = "Remove all $totalCached cached DNS records",
                topBadge = "CLEAR",
                isActionRow = true,
                actionIconRes = R.drawable.ic_delete
            )
        )
        entries.take(40).forEach { e ->
            val staleTag = if (e.isStale) " · STALE" else ""
            options.add(
                StyledOptionItem(
                    id = e.domain,
                    title = e.domain,
                    subtitle = "${e.qtypeName} · TTL ${e.remainingTtlSec}s$staleTag",
                    description = "Tap to evict this domain from RAM cache",
                    topBadge = "EVICT"
                )
            )
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = activeTheme(),
            title = "RAM DNS Cache ($totalCached)",
            subtitle = "HIT RATE $hitRate · TAP TO EVICT",
            headerPill = "${entries.size} SHOWN",
            iconRes = R.drawable.ic_dns,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Close",
            onActionRowClick = { action ->
                when (action.id) {
                    "__refresh_cache__" -> showLiveRamCacheDialog()
                    "__clear_cache__" -> {
                        NullShieldDialogBuilder(ctx)
                            .setTitle("Clear RAM DNS Cache?")
                            .setMessage("Remove all $totalCached cached DNS records from memory?")
                            .setPositiveButton("Clear") { _, _ ->
                                app.dnsCache.clear()
                                updateCacheEntriesMeta()
                                Toast.makeText(ctx, "RAM DNS cache cleared", Toast.LENGTH_SHORT).show()
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                }
            },
            onApply = { chosen ->
                val removed = app.dnsCache.removeDomain(chosen.id)
                Toast.makeText(ctx, "Evicted ${chosen.id} ($removed record(s))", Toast.LENGTH_SHORT).show()
                updateCacheEntriesMeta()
            }
        )
    }

    private fun showActiveRulesPopupDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val enabledLists = cfg.sources.filter { it.enabled }
        val totalCompiled = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        val tempAllows = app.domainEngine.getActiveTemporaryAllows()

        val body = buildString {
            appendLine("Compiled Rules: ${numFmt.format(totalCompiled)} · Profile: ${cfg.profile.name}")
            appendLine()
            appendLine("ACTIVE BLOCKLISTS (${enabledLists.size}):")
            if (enabledLists.isEmpty()) {
                appendLine("  None enabled")
            } else {
                for (src in enabledLists) {
                    val cnt = if (src.domainCount > 0) numFmt.format(src.domainCount) else "not synced"
                    val ov = if (src.domainCount > 0 && src.uniqueAddedCount > 0) {
                        " (+${numFmt.format(src.uniqueAddedCount)} unique)"
                    } else ""
                    appendLine("  • ${src.name}: $cnt$ov")
                }
            }

            appendLine()
            appendLine("PERSONAL RULES:")
            appendLine("  • Whitelist: ${cfg.userWhitelist.size}")
            cfg.userWhitelist.take(5).forEach { r ->
                appendLine("      + ${formatRulePreview(r.domain, r.matchType)}")
            }
            appendLine("  • Blacklist: ${cfg.userBlacklist.size}")
            cfg.userBlacklist.take(5).forEach { r ->
                appendLine("      - ${formatRulePreview(r.domain, r.matchType)}")
            }
            appendLine("  • Local DNS Rewrites: ${cfg.dnsRewrites.size}")
            cfg.dnsRewrites.take(4).forEach { rw ->
                appendLine("      -> ${rw.domain} = ${rw.targetIp}")
            }

            if (cfg.quickBlockIds.isNotEmpty()) {
                val qbNames = cfg.quickBlockIds.mapNotNull { QuickBlockCatalog.byId(it)?.name }
                appendLine("  • Quick Block: ${qbNames.joinToString(", ")}")
            }
            if (cfg.scheduleEnabled && cfg.scheduleServiceIds.isNotEmpty()) {
                val activeStr = if (app.domainEngine.isScheduleActiveNow()) "ACTIVE NOW" else "scheduled"
                appendLine("  • Focus Schedule: ${cfg.scheduleServiceIds.size} service(s) ($activeStr)")
            }
            if (tempAllows.isNotEmpty()) {
                appendLine("  • Temporary Allows: ${tempAllows.size} active")
            }
            val lightRules = app.domainEngine.lightCompiledRuleCount.takeIf { it > 0 } ?: cfg.lightCompiledRuleCount
            if (cfg.lightPackages.isNotEmpty() || lightRules > 0) {
                appendLine("  • Light Filter DB (HaGeZi Light): ${numFmt.format(lightRules)} rules")
            }
            append("  • Per-App: ${cfg.lightPackages.size} light · ${cfg.excludedPackages.size} bypassed · ${cfg.blockedPackages.size} blocked")
        }

        NullShieldDialogBuilder(ctx)
            .setTitle("Active Rules & Lists")
            .setMessage(body)
            .setPositiveButton("Close", null)
            .setNeutralButton("Open Filters") { _, _ ->
                (activity as? MainActivity)?.navigateToProtection(ProtectionHubFragment.SEG_SHIELD)
            }
            .setNegativeButton("Open Rules") { _, _ ->
                (activity as? MainActivity)?.navigateToProtection(ProtectionHubFragment.SEG_RULES)
            }
            .show()
    }

    private fun formatRulePreview(domain: String, type: RuleMatchType): String = when (type) {
        RuleMatchType.EXACT -> domain
        RuleMatchType.SUBDOMAIN -> "*.$domain"
        RuleMatchType.WILDCARD -> domain
        RuleMatchType.REGEX -> "/$domain/"
    }

    private fun updateCacheEntriesMeta() {
        val count = app.dnsCache.size()
        binding.tvCacheEntriesMeta.text = if (count > 0) "$count in RAM · Tap to view" else "Tap for RAM cache"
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
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val rulesCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        val balancedRulesLabel = if (cfg.profile == FilterProfile.BALANCED && rulesCount > 0) {
            "• ${numFmt.format(rulesCount)} RULES"
        } else {
            "• ~470,000 RULES"
        }

        val options = listOf(
            StyledOptionItem(
                id = FilterProfile.LIGHT.name,
                title = "Light",
                subtitle = "(StevenBlack + Peter Lowe)",
                description = "Essential protection · minimal battery & memory footprint",
                topBadge = "• ~154,000 RULES"
            ),
            StyledOptionItem(
                id = FilterProfile.BALANCED.name,
                title = "Balanced",
                subtitle = "(HaGeZi Normal + Threat Intel + Xiaomi)",
                description = "Optimal ad & telemetry blocking · recommended for daily use",
                topBadge = "RECOMMENDED",
                topBadgeHighlight = true,
                tag1 = balancedRulesLabel,
                tag2 = "ZERO BREAKAGE"
            ),
            StyledOptionItem(
                id = FilterProfile.STRICT.name,
                title = "Strict",
                subtitle = "(HaGeZi Pro + Threat Intel + OISD Big + AdGuard)",
                description = "Maximum privacy & threat defense · aggressive blocking",
                topBadge = "• 1.2M+ RULES"
            ),
            StyledOptionItem(
                id = FilterProfile.CUSTOM.name,
                title = "Manage Custom Lists",
                description = "Import, configure, or toggle your own blocklists",
                isActionRow = true,
                actionHint = "(Open Filters)",
                actionIconRes = R.drawable.ic_nav_settings
            )
        )

        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "Filter Profile",
            subtitle = "SELECT PROTECTION LEVEL",
            headerPill = "4 MODES AVAILABLE",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = cfg.profile.name,
            applyButtonText = "APPLY PROFILE",
            onActionRowClick = {
                (activity as? MainActivity)?.navigateToProtection(ProtectionHubFragment.SEG_SHIELD)
            },
            onApply = { chosen ->
                val target = runCatching { FilterProfile.valueOf(chosen.id) }.getOrNull()
                if (target != null && target != FilterProfile.CUSTOM) {
                    switchProfile(target)
                }
            }
        )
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
                        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (theme.id != lastThemeId) {
                            lastThemeId = theme.id
                            applyTheme(theme)
                        }
                        renderConfig(cfg, theme)
                        renderHeroAndWarnings(RuntimeState.current, cfg)
                        renderChart(app.activityLog.stats.value, theme)
                        renderInsights(app.activityLog.stats.value, theme)
                        renderRecentBlocked(app.activityLog.todayBlockedEntries.value, theme)
                    }
                }
                launch {
                    app.activityLog.stats.collect { st ->
                        val cfg = app.configStore.current
                        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        binding.tvBlockedToday.text = numFmt.format(st.blockedToday)
                        binding.tvTotalQueries.text = numFmt.format(st.totalQueriesToday)
                        binding.tvBlockedWeek.text = "7d: ${numFmt.format(st.blockedWeek)} (~${formatBytes(st.estimatedDataSavedWeekBytes)})"
                        binding.tvTotalWeek.text = "7d: ${numFmt.format(st.totalQueriesWeek)}"
                        binding.tvBlockRatePercent.text = String.format(Locale.US, "%.1f%%", st.blockRatePercent)
                        binding.pbBlockRate.progress = (st.blockRatePercent * 10.0).toInt().coerceIn(0, 1000)
                        binding.tvCacheHitRate.text = String.format(Locale.US, "%.1f%%", st.cacheHitPercent)
                        updateCacheEntriesMeta()

                        val rulesCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
                        binding.tvBlockRateSub.text =
                            "${numFmt.format(rulesCount)} rules · ~${formatBytes(st.estimatedDataSavedTodayBytes)} saved"

                        renderChart(st, theme)
                        renderRetryStorm(st.retryStormAlert)
                        updateDnsSubMeta(cfg, st.lastLatencyMs)
                        renderInsights(st, theme)
                        renderWeeklyDigest(st, theme)
                        renderLatencySparkline(st, theme)
                    }
                }
                launch {
                    app.activityLog.todayBlockedEntries.collect { entries ->
                        renderRecentBlocked(entries, activeTheme())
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
                        val cfg = app.configStore.current
                        updateCountdownUi(rt, AppThemeCatalog.resolveEffective(requireContext(), cfg))
                        updateUptimeLabel(rt, cfg)
                        delay(1000L)
                    }
                }
            }
        }
    }

    private fun applyTheme(theme: AppThemeSpec) {
        ThemeStyler.applyToHierarchy(binding.homeScrollRoot, theme, applyRootBackground = true)

        val isBento = theme.heroStyle == HeroStyle.BENTO_COMPACT
        binding.cardHeroBento.visibility = if (isBento) View.VISIBLE else View.GONE
        binding.heroCenterContainer.visibility = if (isBento) View.GONE else View.VISIBLE

        val dnsIconColor = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()
        val badgeBg = ColorUtils.blendARGB(theme.surface, dnsIconColor, if (theme.isLight) 0.12f else 0.18f)
        val badgeStroke = ColorUtils.setAlphaComponent(dnsIconColor, if (theme.isLight) 90 else 110)
        binding.badgeActiveDnsIcon.background = ThemeStyler.pillDrawable(requireContext(), theme, badgeBg, badgeStroke)
        binding.ivActiveDnsIcon.setColorFilter(dnsIconColor)
        binding.pbBlockRate.progressBackgroundTintList = ColorStateList.valueOf(theme.surfaceVariant)
        binding.tvLatencyStats.setTextColor(if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt())
        val assistBtnColor = if (theme.isLight) 0xFF1D6FA5.toInt() else 0xFF58A6FF.toInt()
        binding.btnSafeMode10.setTextColor(assistBtnColor)
        binding.btnWhatBroke.setTextColor(assistBtnColor)
        if (theme.isEditorial) {
            binding.tvBlockedToday.setTextColor(theme.danger)
            binding.tvCacheHitRate.setTextColor(theme.textPrimary)
            binding.tvTotalQueries.setTextColor(theme.textPrimary)
            binding.tvActiveRules.setTextColor(theme.textPrimary)
        }

        val headerTf = if (theme.useMonospaceHeaders) Typeface.MONOSPACE else Typeface.DEFAULT_BOLD
        binding.tvStatusHeader.typeface = headerTf
        binding.tvBentoStatusHeader.typeface = headerTf

        // Force rebuild of dynamic insight/recent rows in the new theme
        lastRecentSignature = ""
        lastCountdownRenderKey = ""
        lastInsightsSignature = ""
    }

    private fun renderConfig(cfg: AppConfig, theme: AppThemeSpec) {
        binding.tvProfileBadge.text = if (theme.heroStyle == HeroStyle.TERMINAL_CONSOLE) {
            "[${cfg.profile.name} ▾]"
        } else {
            "${cfg.profile.name} ▾"
        }
        binding.tvProfileBadge.setTextColor(if (theme.isEditorial) theme.info else theme.accent)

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
        updateCacheEntriesMeta()

        binding.cardBlockRate.visibility = if (cfg.showHomeBlockRate) View.VISIBLE else View.GONE
        binding.cardHourlyChart.visibility = if (cfg.showHomeChart24h) View.VISIBLE else View.GONE
        binding.cardActiveDns.visibility = if (cfg.showHomeActiveDns) View.VISIBLE else View.GONE
        binding.cardTopInsights.visibility = if (cfg.showHomeTopInsights) View.VISIBLE else View.GONE
        binding.cardRecentBlocked.visibility = if (cfg.showHomeRecentBlocked) View.VISIBLE else View.GONE
        updateBatterySetupCard()

        binding.ivBlockRateShield.clearColorFilter()
        binding.ivBlockRateShield.setImageResource(
            if (theme.isLight) R.drawable.ic_shield_hud_light else R.drawable.ic_shield_hud_dark
        )
        binding.pbBlockRate.progressTintList = ColorStateList.valueOf(theme.accent)
        binding.btnViewAllLogs.setTextColor(theme.accent)
        binding.btnResumeNow.setTextColor(theme.accent)
        binding.btnResumeNow.strokeColor = ColorStateList.valueOf(theme.accent)
    }

    private fun updateUptimeLabel(rt: RuntimeSnapshot, cfg: AppConfig) {
        val text = when {
            rt.vpnStatus == VpnStatus.ACTIVE && cfg.sessionStartedAtMs > 0L -> {
                val up = formatUptime(System.currentTimeMillis() - cfg.sessionStartedAtMs)
                val modeTag = if (cfg.alwaysOnEnabled) "Always-On" else "Manual"
                val recStr = if (cfg.autoRecoveryCount > 0) " · ${cfg.autoRecoveryCount} rec" else ""
                "Uptime $up · $modeTag$recStr"
            }
            rt.vpnStatus == VpnStatus.PAUSED -> "Paused · Always-On standby"
            cfg.alwaysOnEnabled -> "Always-On ready · Auto-recoveries: ${cfg.autoRecoveryCount}"
            else -> "Standby"
        }
        binding.tvUptimeMeta.text = text
        binding.tvBentoUptimeMeta.text = text
    }

    private fun renderChart(st: StatsSnapshot, theme: AppThemeSpec) {
        binding.btnChart24h.setTextColor(if (chartRangeMode == 0) theme.accent else theme.textSecondary)
        binding.btnChart7d.setTextColor(if (chartRangeMode == 1) theme.accent else theme.textSecondary)
        binding.btnChart30d.setTextColor(if (chartRangeMode == 2) theme.accent else theme.textSecondary)
        when (chartRangeMode) {
            1 -> {
                binding.hourlyChart.setDailyData(st.dailyTrend7d, theme)
                binding.tvBlockedWeek.text = "7d: ${numFmt.format(st.blockedWeek)} (~${formatBytes(st.estimatedDataSavedWeekBytes)})"
                binding.tvTotalWeek.text = "7d: ${numFmt.format(st.totalQueriesWeek)}"
            }
            2 -> {
                binding.hourlyChart.setMonthlyData(st.dailyTrend30d, theme)
                binding.tvBlockedWeek.text = "30d: ${numFmt.format(st.blockedMonth)} (~${formatBytes(st.estimatedDataSavedMonthBytes)})"
                binding.tvTotalWeek.text = "30d: ${numFmt.format(st.totalQueriesMonth)}"
            }
            else -> {
                binding.hourlyChart.setData(st.hourlyBlocked, st.hourlyAllowed, theme)
                binding.tvBlockedWeek.text = "7d: ${numFmt.format(st.blockedWeek)} (~${formatBytes(st.estimatedDataSavedWeekBytes)})"
                binding.tvTotalWeek.text = "7d: ${numFmt.format(st.totalQueriesWeek)}"
            }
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
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)

        binding.cardPrivateDnsWarning.visibility = if (rt.privateDnsActive) View.VISIBLE else View.GONE
        binding.cardCaptivePortal.visibility = if (rt.captivePortalDetected) View.VISIBLE else View.GONE
        val staleDays = 3L
        val isStale = cfg.lastGlobalSyncMs > 0L && (System.currentTimeMillis() - cfg.lastGlobalSyncMs) > staleDays * 86_400_000L
        binding.cardStaleListsWarning.visibility = if (isStale) View.VISIBLE else View.GONE
        if (isStale) {
            val daysAgo = ((System.currentTimeMillis() - cfg.lastGlobalSyncMs) / 86_400_000L)
            binding.tvStaleListsDesc.text = "Last sync was ${daysAgo}d ago · Tap to sync now"
            binding.cardStaleListsWarning.setOnClickListener {
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
            }
        }

        val showTrusted = cfg.trustedWifiEnabled && rt.trustedWifiBypass && rt.vpnStatus == VpnStatus.ACTIVE
        binding.cardTrustedWifiBanner.visibility = if (showTrusted) View.VISIBLE else View.GONE
        if (showTrusted) {
            binding.tvTrustedWifiBannerDesc.text =
                "Connected to '${rt.currentWifiSsid}'. Filtering is auto-paused and will resume automatically when you leave this Wi-Fi."
        }

        val ringColor: Int
        val isActiveShield: Boolean
        val statusText: String
        val subtitleText: String

        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                val safeActive = rt.isSafeModeActive()
                if (showTrusted) {
                    ringColor = theme.info
                    isActiveShield = false
                    statusText = formatStatusLabel("Trusted Wi-Fi", theme)
                    subtitleText = "Auto-paused on ${rt.currentWifiSsid}"
                    binding.btnPauseMenu.visibility = View.GONE
                    binding.rowCountdownActions.visibility = View.GONE
                } else if (safeActive) {
                    ringColor = theme.info
                    isActiveShield = true
                    statusText = formatStatusLabel("Safe Mode (Light)", theme)
                    subtitleText = formatCountdownLabel("Full protection resumes in", rt.safeModeUntilMs)
                    binding.btnPauseMenu.visibility = View.GONE
                    binding.rowCountdownActions.visibility = View.VISIBLE
                    binding.btnExtendPause5.visibility = View.GONE
                    binding.btnResumeNow.visibility = View.GONE
                    binding.btnExitSafeMode.visibility = View.VISIBLE
                    binding.btnStayOff.visibility = View.GONE
                } else {
                    ringColor = theme.accent
                    isActiveShield = true
                    statusText = formatStatusLabel(getString(R.string.status_protected), theme)
                    subtitleText = if (app.domainEngine.isScheduleActiveNow()) {
                        "DNS-only tunnel · Focus Schedule active"
                    } else {
                        getString(R.string.subtitle_vpn_active)
                    }
                    binding.btnPauseMenu.visibility = View.VISIBLE
                    binding.rowCountdownActions.visibility = View.GONE
                }
            }
            VpnStatus.PAUSED -> {
                ringColor = theme.warning
                isActiveShield = false
                statusText = formatStatusLabel(getString(R.string.status_paused), theme)
                subtitleText = formatCountdownLabel("Pass-through · Auto-resumes in", rt.pauseUntilMs)
                binding.btnPauseMenu.visibility = View.GONE
                binding.rowCountdownActions.visibility = View.VISIBLE
                binding.btnExtendPause5.visibility = View.VISIBLE
                binding.btnResumeNow.visibility = View.VISIBLE
                binding.btnExitSafeMode.visibility = View.GONE
                binding.btnStayOff.visibility = View.GONE
            }
            VpnStatus.INACTIVE -> {
                ringColor = theme.danger
                isActiveShield = false
                statusText = formatStatusLabel(getString(R.string.status_unprotected), theme)
                val hasAutoProtect = rt.unprotectedAutoProtectUntilMs > System.currentTimeMillis()
                subtitleText = if (hasAutoProtect) {
                    formatCountdownLabel("Unprotected · Auto-protect in", rt.unprotectedAutoProtectUntilMs)
                } else {
                    getString(R.string.subtitle_inactive)
                }
                binding.btnPauseMenu.visibility = View.GONE
                binding.rowCountdownActions.visibility = if (hasAutoProtect) View.VISIBLE else View.GONE
                binding.btnExtendPause5.visibility = View.GONE
                binding.btnResumeNow.visibility = View.GONE
                binding.btnExitSafeMode.visibility = View.GONE
                binding.btnStayOff.visibility = if (hasAutoProtect) View.VISIBLE else View.GONE
            }
        }

        if (theme.isEditorial && isActiveShield) {
            val full = "$statusText •"
            val sp = SpannableString(full)
            sp.setSpan(ForegroundColorSpan(ringColor), full.length - 1, full.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            binding.tvStatusHeader.text = sp
            binding.tvStatusHeader.setTextColor(theme.textPrimary)
        } else {
            binding.tvStatusHeader.text = statusText
            binding.tvStatusHeader.setTextColor(ringColor)
        }
        binding.tvStatusSubtitle.text = subtitleText

        binding.tvBentoStatusHeader.text = statusText
        binding.tvBentoStatusHeader.setTextColor(ringColor)
        binding.tvBentoStatusSubtitle.text = subtitleText

        binding.powerShieldView.configure(theme, ringColor, isActiveShield, cfg.powerButtonStyleId, cfg.powerButtonSpeed, cfg.powerButtonIcon)
        binding.powerShieldBento.configure(theme, ringColor, isActiveShield, cfg.powerButtonStyleId, cfg.powerButtonSpeed, cfg.powerButtonIcon)
        updateCountdownUi(rt, theme)
        updateUptimeLabel(rt, cfg)
    }

    private fun formatStatusLabel(base: String, theme: AppThemeSpec): String {
        return if (theme.heroStyle == HeroStyle.TERMINAL_CONSOLE) {
            "[${base.uppercase(Locale.US)}]"
        } else {
            base
        }
    }

    private fun renderInsights(st: StatsSnapshot, theme: AppThemeSpec) {
        val ctx = requireContext()
        binding.btnInsightsDomains.setTextColor(if (!showInsightApps) theme.accent else theme.textSecondary)
        binding.btnInsightsApps.setTextColor(if (showInsightApps) theme.accent else theme.textSecondary)

        val items = if (showInsightApps) st.topTrackerApps else st.topBlockedDomains
        val sig = "$showInsightApps|${theme.id}|" + items.joinToString(",") { "${it.key}:${it.count}" }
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
            row.tvTopLabel.setTextColor(theme.textPrimary)
            val insightBlue = if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt()
            row.tvTopCount.text = numFmt.format(item.count)
            row.tvTopCount.setTextColor(insightBlue)
            row.pbTopShare.progress = ((item.count * 100L) / maxCount).toInt().coerceIn(4, 100)
            row.pbTopShare.progressTintList = ColorStateList.valueOf(insightBlue)
            row.pbTopShare.progressBackgroundTintList = ColorStateList.valueOf(theme.surfaceVariant)
            row.root.setOnClickListener {
                if (!showInsightApps) {
                    SiteAnalyzerDialog.show(ctx, app, item.key)
                } else {
                    showAppInspectorDialog(item.key, item.label)
                }
            }
            binding.containerTopInsights.addView(row.root)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun setupRecentBlockedNestedScroll() {
        var lastY = 0f
        binding.rvRecentBlocked.setOnTouchListener { v, ev ->
            val rv = v as RecyclerView
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    lastY = ev.y
                    val canScroll = rv.canScrollVertically(1) || rv.canScrollVertically(-1)
                    v.parent?.requestDisallowInterceptTouchEvent(canScroll)
                }
                MotionEvent.ACTION_MOVE -> {
                    val dy = ev.y - lastY
                    lastY = ev.y
                    val dir = if (dy < 0f) 1 else -1
                    v.parent?.requestDisallowInterceptTouchEvent(rv.canScrollVertically(dir))
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                }
            }
            false
        }
    }

    private fun renderRecentBlocked(entries: List<DnsLogEntry>, theme: AppThemeSpec) {
        val recent = entries.filter { it.action == DnsAction.BLOCKED }
        val headId = recent.firstOrNull()?.id ?: 0L
        val tailId = recent.lastOrNull()?.id ?: 0L
        val sig = "${theme.id}|${recent.size}|$headId|$tailId"
        if (sig == lastRecentSignature) return
        lastRecentSignature = sig

        binding.tvRecentBlockedCount.text = if (recent.isEmpty()) "" else "(${numFmt.format(recent.size)} today)"
        binding.tvRecentBlockedCount.setTextColor(theme.textSecondary)

        if (recent.isEmpty()) {
            binding.rvRecentBlocked.visibility = View.GONE
            binding.tvEmptyRecentBlocked.visibility = View.VISIBLE
            recentBlockedAdapter.submitList(emptyList())
            return
        }
        binding.tvEmptyRecentBlocked.visibility = View.GONE
        binding.rvRecentBlocked.visibility = View.VISIBLE

        val dp = resources.displayMetrics.density
        val targetHeight = if (recent.size > 20) {
            (20 * 52f * dp).toInt()
        } else {
            ViewGroup.LayoutParams.WRAP_CONTENT
        }
        val lp = binding.rvRecentBlocked.layoutParams
        if (lp.height != targetHeight) {
            lp.height = targetHeight
            binding.rvRecentBlocked.layoutParams = lp
        }

        val nowMs = System.currentTimeMillis()
        val tid = theme.id
        val rows = recent.mapIndexed { idx, entry ->
            RecentBlockedRowModel(
                entry = entry,
                themeId = tid,
                isFirst = (idx == 0),
                isLast = (idx == recent.lastIndex),
                nowBucketSec = nowMs / 30_000L
            )
        }
        recentBlockedAdapter.submitList(rows)
    }

    private fun showRecentBlockedEntryDialog(entry: DnsLogEntry) {
        val options = listOf(
            StyledOptionItem("t5", "Temporary allow 5 min", description = "Auto-expires after 5 minutes", topBadge = "TEMP"),
            StyledOptionItem("t15", "Temporary allow 15 min", description = "Auto-expires after 15 minutes", topBadge = "TEMP"),
            StyledOptionItem("t60", "Temporary allow 60 min", description = "Auto-expires after 1 hour", topBadge = "TEMP"),
            StyledOptionItem("wl", "Allow permanently (Whitelist)", description = "Always bypass blocklists for this domain", topBadge = "EXACT", topBadgeHighlight = true),
            StyledOptionItem("test", "Test rule", description = "Inspect which list or rule matched", isActionRow = true, actionIconRes = R.drawable.ic_dns)
        )
        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = activeTheme(),
            title = entry.domain,
            subtitle = "BLOCKED · ${entry.reason.name}",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = "",
            cancelButtonText = "Close",
            instantSelect = true,
            onActionRowClick = { SiteAnalyzerDialog.show(requireContext(), app, entry.domain) },
            onApply = { chosen ->
                when (chosen.id) {
                    "t5" -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 5)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Allowed for 5 min: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    "t15" -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 15)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Allowed for 15 min: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    "t60" -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 60)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Allowed for 60 min: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    "wl" -> {
                        app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Whitelisted: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        )
    }

    private data class RecentBlockedRowModel(
        val entry: DnsLogEntry,
        val themeId: String,
        val isFirst: Boolean,
        val isLast: Boolean,
        val nowBucketSec: Long
    )

    private class RecentBlockedAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val timeFmt: SimpleDateFormat,
        private val onAllow: (DnsLogEntry) -> Unit,
        private val onRowClick: (DnsLogEntry) -> Unit
    ) : ListAdapter<RecentBlockedRowModel, RecentBlockedAdapter.VH>(DIFF) {

        class VH(val binding: ItemRecentBlockedBinding) : RecyclerView.ViewHolder(binding.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemRecentBlockedBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = getItem(position)
            val entry = item.entry
            val row = holder.binding
            val ctx = row.root.context
            val theme = themeProvider()
            val nowMs = System.currentTimeMillis()

            row.tvRecentDomain.text = entry.domain
            row.tvRecentDomain.setTextColor(theme.danger)
            val ts = timeFmt.format(Date(entry.timestampMs))
            val appPart = if (entry.appLabel.isNotBlank()) " · ${entry.appLabel}" else ""
            row.tvRecentMeta.text = "$ts$appPart · ${entry.queryType} · ${entry.reason.name}"
            row.tvRecentMeta.setTextColor(theme.textSecondary)

            if (theme.isEditorial) {
                val sec = ((nowMs - entry.timestampMs) / 1000L).coerceAtLeast(0L)
                val ageTxt = when {
                    sec < 60L -> "${sec}s\nnow"
                    sec < 3600L -> "${sec / 60L}\nmin"
                    else -> "${sec / 3600L}\nh"
                }
                row.tvRecentTimeCol.visibility = View.VISIBLE
                row.tvRecentTimeCol.text = ageTxt
                row.tvRecentTimeCol.setTextColor(if (sec < 3600L) theme.danger else theme.textSecondary)
                row.recentTimelineSpine.visibility = View.VISIBLE
                row.recentTimelineSpine.configure(
                    spineColor = theme.outline,
                    dotColor = theme.danger,
                    hideTop = item.isFirst,
                    hideBottom = item.isLast,
                    highlightRing = sec < 3600L
                )
                row.viewRecentDot.visibility = View.GONE
                row.root.background = if (!item.isLast) ThemeStyler.editorialRowDividerDrawable(ctx, theme) else null
                row.btnRecentAllow.background = null
                row.btnRecentAllow.setTextColor(theme.accent)
            } else {
                row.tvRecentTimeCol.visibility = View.GONE
                row.recentTimelineSpine.visibility = View.GONE
                row.viewRecentDot.visibility = View.VISIBLE
                row.btnRecentAllow.setTextColor(theme.accent)
                row.btnRecentAllow.background = ThemeStyler.pillDrawable(ctx, theme, theme.accentContainer, theme.accent)
            }

            row.btnRecentAllow.setOnClickListener { onAllow(entry) }
            row.root.setOnClickListener { onRowClick(entry) }
        }

        companion object {
            private val DIFF = object : DiffUtil.ItemCallback<RecentBlockedRowModel>() {
                override fun areItemsTheSame(a: RecentBlockedRowModel, b: RecentBlockedRowModel): Boolean =
                    a.entry.id == b.entry.id

                override fun areContentsTheSame(a: RecentBlockedRowModel, b: RecentBlockedRowModel): Boolean =
                    a == b
            }
        }
    }

    private fun formatCountdownLabel(prefix: String, targetMs: Long): String {
        val remMs = (targetMs - System.currentTimeMillis()).coerceAtLeast(0L)
        val totalSec = (remMs + 999L) / 1000L
        val mins = totalSec / 60L
        val secs = totalSec % 60L
        val timeStr = String.format(Locale.US, "%02d:%02d", mins, secs)
        return "$prefix $timeStr"
    }

    private fun updateCountdownUi(rt: RuntimeSnapshot, theme: AppThemeSpec) {
        val nowMs = System.currentTimeMillis()
        val activeBucket = when {
            rt.vpnStatus == VpnStatus.PAUSED && rt.pauseUntilMs > nowMs -> "P:${(rt.pauseUntilMs - nowMs) / 1000L}:${theme.id}"
            rt.isSafeModeActive(nowMs) -> "S:${(rt.safeModeUntilMs - nowMs) / 1000L}:${theme.id}"
            rt.vpnStatus == VpnStatus.INACTIVE && rt.unprotectedAutoProtectUntilMs > nowMs -> "U:${(rt.unprotectedAutoProtectUntilMs - nowMs) / 1000L}:${theme.id}"
            else -> "NONE:${theme.id}"
        }
        if (activeBucket == lastCountdownRenderKey) return
        lastCountdownRenderKey = activeBucket
        val ctx = requireContext()

        fun formatBig(remMs: Long): String {
            val totalSec = (remMs + 999L) / 1000L
            val mins = totalSec / 60L
            val secs = totalSec % 60L
            return String.format(Locale.US, "%02d:%02d", mins, secs)
        }

        when {
            rt.vpnStatus == VpnStatus.PAUSED && rt.pauseUntilMs > nowMs -> {
                val remMs = (rt.pauseUntilMs - nowMs).coerceAtLeast(0L)
                val totalMs = (rt.pauseUntilMs - rt.pauseStartedAtMs).coerceAtLeast(1000L)
                val frac = (remMs.toFloat() / totalMs.toFloat()).coerceIn(0f, 1f)
                val bigStr = formatBig(remMs)
                binding.tvCountdownBig.visibility = View.VISIBLE
                binding.tvCountdownBig.text = "PAUSED · $bigStr"
                binding.tvCountdownBig.setTextColor(theme.warning)
                binding.tvCountdownBig.background = ThemeStyler.pillDrawable(
                    ctx, theme, ColorUtils.blendARGB(theme.surface, theme.warning, 0.14f), theme.warning
                )
                val sub = formatCountdownLabel("Pass-through · Auto-resumes in", rt.pauseUntilMs)
                binding.tvStatusSubtitle.text = sub
                binding.tvBentoStatusSubtitle.text = sub
                binding.powerShieldView.setCountdownProgress(frac, theme.warning)
                binding.powerShieldBento.setCountdownProgress(frac, theme.warning)
            }
            rt.isSafeModeActive(nowMs) -> {
                val remMs = (rt.safeModeUntilMs - nowMs).coerceAtLeast(0L)
                val totalMs = (rt.safeModeUntilMs - rt.safeModeStartedAtMs).coerceAtLeast(1000L)
                val frac = (remMs.toFloat() / totalMs.toFloat()).coerceIn(0f, 1f)
                val bigStr = formatBig(remMs)
                binding.tvCountdownBig.visibility = View.VISIBLE
                binding.tvCountdownBig.text = "SAFE MODE · $bigStr"
                binding.tvCountdownBig.setTextColor(theme.info)
                binding.tvCountdownBig.background = ThemeStyler.pillDrawable(
                    ctx, theme, ColorUtils.blendARGB(theme.surface, theme.info, 0.14f), theme.info
                )
                val sub = formatCountdownLabel("Full protection resumes in", rt.safeModeUntilMs)
                binding.tvStatusSubtitle.text = sub
                binding.tvBentoStatusSubtitle.text = sub
                binding.powerShieldView.setCountdownProgress(frac, theme.info)
                binding.powerShieldBento.setCountdownProgress(frac, theme.info)
            }
            rt.vpnStatus == VpnStatus.INACTIVE && rt.unprotectedAutoProtectUntilMs > nowMs -> {
                val remMs = (rt.unprotectedAutoProtectUntilMs - nowMs).coerceAtLeast(0L)
                val totalMs = (rt.unprotectedAutoProtectUntilMs - rt.unprotectedTimerStartedAtMs).coerceAtLeast(1000L)
                val frac = (remMs.toFloat() / totalMs.toFloat()).coerceIn(0f, 1f)
                val bigStr = formatBig(remMs)
                binding.tvCountdownBig.visibility = View.VISIBLE
                binding.tvCountdownBig.text = "AUTO-PROTECT · $bigStr"
                binding.tvCountdownBig.setTextColor(theme.danger)
                binding.tvCountdownBig.background = ThemeStyler.pillDrawable(
                    ctx, theme, ColorUtils.blendARGB(theme.surface, theme.danger, 0.14f), theme.danger
                )
                val sub = formatCountdownLabel("Unprotected · Auto-protect in", rt.unprotectedAutoProtectUntilMs)
                binding.tvStatusSubtitle.text = sub
                binding.tvBentoStatusSubtitle.text = sub
                binding.powerShieldView.setCountdownProgress(frac, theme.danger)
                binding.powerShieldBento.setCountdownProgress(frac, theme.danger)
            }
            else -> {
                binding.tvCountdownBig.visibility = View.GONE
                binding.powerShieldView.setCountdownProgress(null)
                binding.powerShieldBento.setCountdownProgress(null)
            }
        }
    }

    private fun showCustomPauseDialog() {
        val ctx = requireContext()
        val options = listOf(
            StyledOptionItem("2", "2 minutes", description = "Quick login or OTP check", topBadge = "QUICK"),
            StyledOptionItem("10", "10 minutes", description = "Short payment or checkout window", topBadge = "10M"),
            StyledOptionItem("30", "30 minutes", description = "Half-hour pass-through", topBadge = "30M"),
            StyledOptionItem("120", "2 hours", description = "Extended pass-through", topBadge = "2H"),
            StyledOptionItem("custom", "Custom minutes…", description = "Type any duration between 1 and 240 min", isActionRow = true, actionIconRes = R.drawable.ic_nav_settings)
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = activeTheme(), title = "Pause Protection", subtitle = "SELECT PASS-THROUGH DURATION",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = "10", instantSelect = true, cancelButtonText = "Cancel",
            onActionRowClick = {
                val input = EditText(ctx).apply { hint = "Minutes (1 - 240)"; inputType = android.text.InputType.TYPE_CLASS_NUMBER; setPadding(42, 28, 42, 28) }
                NullShieldDialogBuilder(ctx).setTitle("Custom Pause Duration").setView(input)
                    .setPositiveButton("Pause") { _, _ -> input.text?.toString()?.toIntOrNull()?.coerceIn(1, 240)?.let { NullShieldVpnService.pause(ctx, it) } }
                    .setNegativeButton("Cancel", null).show()
            },
            onApply = { chosen -> chosen.id.toIntOrNull()?.let { NullShieldVpnService.pause(ctx, it) } }
        )
    }

    private fun showWhatBrokeWizardDialog() {
        val ctx = requireContext()
        val recent = app.activityLog.getRecentBlockedSince(300_000L)
        if (recent.isEmpty()) {
            NullShieldDialogBuilder(ctx)
                .setTitle("What Broke? (Last 300s)")
                .setMessage("No domains were blocked in the last 300 seconds (5 min).\n\nIf a site or app is failing right now, try Safe Mode 10m to temporarily switch to Light filtering.")
                .setPositiveButton("Safe mode (10 min)") { _, _ -> if (RuntimeState.current.vpnStatus == VpnStatus.ACTIVE) NullShieldVpnService.startSafeMode(ctx, 10) }
                .setNegativeButton("Close", null).show()
            return
        }
        val grouped = LinkedHashMap<String, Pair<DnsLogEntry, Int>>()
        for (e in recent) {
            val prev = grouped[e.domain]
            if (prev == null) grouped[e.domain] = e to 1 else grouped[e.domain] = prev.first to (prev.second + 1)
        }
        val options = grouped.entries.take(15).map { (dom, pair) ->
            val e = pair.first
            StyledOptionItem(dom, dom, subtitle = "${e.appLabel.ifBlank { "System" }} · ${e.reason.name}", description = "Tap to temporarily allow for 15 minutes", topBadge = "×${pair.second}", topBadgeHighlight = true)
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = activeTheme(), title = "What Broke? (Last 300s)", subtitle = "TAP A DOMAIN TO UNBLOCK FOR 15M",
            headerPill = "${options.size} BLOCKED", iconRes = R.drawable.ic_warning, options = options, selectedId = "", instantSelect = true, cancelButtonText = "Close",
            onApply = { chosen ->
                app.domainEngine.addTemporaryAllow(chosen.id, 15)
                app.dnsCache.clear()
                app.activityLog.reclassifyDomain(chosen.id, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                Toast.makeText(ctx, "Temporarily allowed (15m): ${chosen.id}", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun showSafeModePassedDomainsDialog() {
        val passed = app.activityLog.stats.value.safeModePassedDomains
        if (passed.isEmpty()) {
            Toast.makeText(requireContext(), "Full protection restored", Toast.LENGTH_SHORT).show()
            return
        }
        val options = passed.take(20).map { dom -> StyledOptionItem(dom, dom, description = "Passed during Safe Mode — tap to whitelist permanently", topBadge = "PASSED") }
        StyledDialogHelper.showSingleChoice(
            context = requireContext(), theme = activeTheme(), title = "Safe Mode Report", subtitle = "DOMAINS THAT PASSED IN LIGHT MODE",
            headerPill = "${passed.size} FOUND", iconRes = R.drawable.ic_shield_filled, options = options, selectedId = "", instantSelect = true, cancelButtonText = "Done",
            onApply = { chosen ->
                app.configStore.addWhitelist(chosen.id, includeSubdomains = false, note = "Added from Safe Mode")
                Toast.makeText(requireContext(), "Whitelisted: ${chosen.id}", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun renderWeeklyDigest(st: StatsSnapshot, theme: AppThemeSpec) {
        val rate7d = if (st.totalQueriesWeek > 0L) (st.blockedWeek * 100.0) / st.totalQueriesWeek else 0.0
        val deltaText = if (st.prevWeekBlocked > 0L) {
            val pct = (((st.blockedWeek - st.prevWeekBlocked) * 100.0) / st.prevWeekBlocked).toInt()
            if (pct >= 0) "+${pct}% vs last wk" else "${pct}% vs last wk"
        } else {
            String.format(Locale.US, "%.1f%% 7D", rate7d)
        }
        binding.tvDigestDeltaBadge.text = deltaText
        binding.tvDigestDeltaBadge.setTextColor(theme.accent)
        binding.tvDigestLine1.text = "Screen-off blocked: ${numFmt.format(st.screenOffBlockedToday)} · New domains today: ${st.newDomainsToday}"
        val noisy = st.topScreenOffApps.firstOrNull() ?: st.topTrackerApps.firstOrNull()
        val noisyStr = if (noisy != null) "Noisiest: ${noisy.label} (${numFmt.format(noisy.count)})" else "Tap for Screen-Off & Weekly report"
        binding.tvDigestLine2.text = "7d saved ~${formatBytes(st.estimatedDataSavedWeekBytes)} · $noisyStr"
    }

    private fun showWeeklyDigestAndScreenOffDialog() {
        val ctx = requireContext()
        val st = app.activityLog.stats.value
        val rate7d = if (st.totalQueriesWeek > 0L) String.format(Locale.US, "%.1f%%", (st.blockedWeek * 100.0) / st.totalQueriesWeek) else "0%"
        val options = mutableListOf(
            StyledOptionItem("__summary__", "7-Day Privacy Summary", subtitle = "${numFmt.format(st.blockedWeek)} blocked ($rate7d) · ~${formatBytes(st.estimatedDataSavedWeekBytes)} saved", description = "Previous week: ${numFmt.format(st.prevWeekBlocked)} blocked · New domains today: ${st.newDomainsToday}", topBadge = "WEEKLY", topBadgeHighlight = true),
            StyledOptionItem("__screenoff__", "Screen-Off Activity Today", subtitle = "${numFmt.format(st.screenOffBlockedToday)} trackers blocked while screen was off", description = "Apps below called home in the background while your phone was locked", topBadge = "SLEEP")
        )
        st.topScreenOffApps.forEach { item ->
            options.add(StyledOptionItem("app:${item.key}", item.label, subtitle = item.key, description = "Tap to open App Inspector & change policy", topBadge = "${numFmt.format(item.count)} off-screen", isActionRow = true, actionIconRes = R.drawable.ic_shield_filled))
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = activeTheme(), title = "Privacy Digest & Screen-Off", subtitle = "WEEKLY & BACKGROUND TRACKING",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = "__summary__", instantSelect = true, cancelButtonText = "Close",
            onActionRowClick = { chosen -> if (chosen.id.startsWith("app:")) showAppInspectorDialog(chosen.id.removePrefix("app:"), chosen.title) },
            onApply = { _ -> }
        )
    }

    private fun showAppInspectorDialog(pkg: String, fallbackLabel: String) {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val stats = app.activityLog.getAppInspectorStats(pkg, fallbackLabel)
        val total = stats.blockedCount + stats.allowedCount
        val pct = if (total > 0L) String.format(Locale.US, "%.1f%%", (stats.blockedCount * 100.0) / total) else "0%"
        val curPolicy = app.configStore.getAppPolicy(pkg)
        val isPinned = pkg in cfg.watchlistApps
        val customDns = cfg.appCustomDnsMap[pkg]?.let { id -> UpstreamPresets.allAvailable(cfg).firstOrNull { it.id == id }?.shortName } ?: "System Default"
        val topDomainsSummary = if (stats.topBlockedDomains.isEmpty()) "No recent blocked domains in buffer" else stats.topBlockedDomains.joinToString("\n") { "• ${it.first} (×${it.second})" }

        val options = listOf(
            StyledOptionItem("stats", "Blocked: ${numFmt.format(stats.blockedCount)} ($pct) · Off-screen: ${stats.screenOffBlockedCount}", subtitle = "Top trackers:", description = topDomainsSummary, topBadge = curPolicy.name, topBadgeHighlight = true),
            StyledOptionItem(AppDnsPolicy.FILTER.name, "Policy: Full Filtering", description = "All active lists, CNAME & Anti-DoH", topBadge = if (curPolicy == AppDnsPolicy.FILTER) "ACTIVE" else ""),
            StyledOptionItem(AppDnsPolicy.LIGHT.name, "Policy: Light Filtering", description = "Ads only (HaGeZi Multi Light)", topBadge = if (curPolicy == AppDnsPolicy.LIGHT) "ACTIVE" else ""),
            StyledOptionItem(AppDnsPolicy.BYPASS.name, "Policy: Bypass VPN", description = "Exclude app from tunnel", topBadge = if (curPolicy == AppDnsPolicy.BYPASS) "ACTIVE" else ""),
            StyledOptionItem(AppDnsPolicy.BLOCK_ALL.name, "Policy: Kill-Switch", description = "Block all DNS for this app", topBadge = if (curPolicy == AppDnsPolicy.BLOCK_ALL) "ACTIVE" else ""),
            StyledOptionItem("pin", if (isPinned) "Unpin from Watchlist" else "Pin to Watchlist", description = "Alert whenever this app connects", isActionRow = true, actionHint = if (isPinned) "PINNED" else "OFF", actionIconRes = R.drawable.ic_warning),
            StyledOptionItem("dns", "Per-App Custom DNS", subtitle = "Current: $customDns", isActionRow = true, actionHint = "EDIT", actionIconRes = R.drawable.ic_dns)
        )
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = theme, title = stats.appLabel, subtitle = pkg, headerPill = "APP INSPECTOR",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = curPolicy.name, instantSelect = true, cancelButtonText = "Close",
            onActionRowClick = { chosen ->
                when (chosen.id) {
                    "pin" -> {
                        val added = app.configStore.toggleWatchlistApp(pkg)
                        Toast.makeText(ctx, if (added) "Pinned ${stats.appLabel} to Watchlist" else "Removed from Watchlist", Toast.LENGTH_SHORT).show()
                    }
                    "dns" -> showPerAppDnsPicker(pkg, stats.appLabel)
                }
            },
            onApply = { chosen ->
                val next = runCatching { AppDnsPolicy.valueOf(chosen.id) }.getOrNull() ?: return@showSingleChoice
                val bypassChanged = (curPolicy == AppDnsPolicy.BYPASS) != (next == AppDnsPolicy.BYPASS)
                app.configStore.setAppPolicy(pkg, next)
                if (bypassChanged) NullShieldVpnService.reload(ctx)
                if (next == AppDnsPolicy.LIGHT && !app.domainEngine.hasLightDatabaseOnDisk()) {
                    app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
                }
                Toast.makeText(ctx, "${stats.appLabel} -> ${next.name}", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun showPerAppDnsPicker(pkg: String, label: String) {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val available = UpstreamPresets.allAvailable(cfg)
        val curId = cfg.appCustomDnsMap[pkg] ?: ""
        val options = mutableListOf(StyledOptionItem("", "System Default DNS", description = "Follow NullShield primary upstream", topBadge = "DEFAULT"))
        available.forEach { p -> options.add(StyledOptionItem(p.id, p.shortName, subtitle = p.endpoint, topBadge = p.protocol.name)) }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = activeTheme(), title = "Custom DNS · $label", subtitle = "PER-APP UPSTREAM OVERRIDE",
            iconRes = R.drawable.ic_dns, options = options, selectedId = curId, applyButtonText = "APPLY",
            onApply = { chosen ->
                app.configStore.setAppCustomDns(pkg, chosen.id.ifBlank { null })
                Toast.makeText(ctx, "$label DNS: ${chosen.title}", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun formatUptime(elapsedMs: Long): String {
        val totalSec = (elapsedMs / 1000L).coerceAtLeast(0L)
        val days = totalSec / 86400L
        val hours = (totalSec % 86400L) / 3600L
        val mins = (totalSec % 3600L) / 60L
        val secs = totalSec % 60L
        return if (days > 0L) {
            String.format(Locale.US, "%dd %02d:%02d:%02d", days, hours, mins, secs)
        } else {
            String.format(Locale.US, "%02d:%02d:%02d", hours, mins, secs)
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
        _binding?.powerShieldView?.stopAnim()
        _binding?.powerShieldBento?.stopAnim()
        lastThemeId = ""
        lastRecentSignature = ""
        lastCountdownRenderKey = ""
        lastInsightsSignature = ""
        super.onDestroyView()
        _binding = null
    }
}
