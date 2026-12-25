package com.nullshield.dns.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.graphics.ColorUtils
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.DnsRewriteRule
import com.nullshield.dns.data.DomainRule
import com.nullshield.dns.data.RuleMatchType
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.databinding.FragmentRulesBinding
import com.nullshield.dns.databinding.ItemAppEntryBinding
import com.nullshield.dns.databinding.ItemDomainRuleBinding
import com.nullshield.dns.databinding.ItemRewriteRuleBinding
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class RulesFragment : Fragment() {

    private enum class RulesTab { WHITELIST, BLACKLIST, REWRITES, APPS }

    private data class AppEntry(
        val packageName: String,
        val label: String,
        val isHeadlessSystem: Boolean,
        val icon: Drawable
    )

    private data class AppRowModel(
        val entry: AppEntry,
        val policy: AppDnsPolicy,
        val themeId: String,
        val isSelected: Boolean = false
    )

    private data class DomainRowModel(
        val rule: DomainRule,
        val themeId: String,
        val isSelected: Boolean = false
    , val isBlacklist: Boolean = false)

    private data class RewriteRowModel(
        val rule: DnsRewriteRule,
        val themeId: String
    )

    private var _binding: FragmentRulesBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentTab = RulesTab.APPS
    private var pendingOpenApps = false
    private var installedApps: List<AppEntry> = emptyList()
    private var appsLoaded = false
    private var appSearchQuery = ""
    private var ruleSearchQuery = ""
    private var rewriteSearchQuery = ""
    private var ruleOptionsExpanded = false
    private var selectedRuleExpiryDays = 0
    private val selectedBulkRules = LinkedHashSet<String>()
    private val selectedBulkApps = LinkedHashSet<String>()
    private var showSystemApps = false
    private var vpnReloadJob: Job? = null
    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)

    private lateinit var domainAdapter: DomainRuleAdapter
    private lateinit var rewriteAdapter: RewriteRuleAdapter
    private lateinit var appsAdapter: AppsAdapter

    private val importTxtLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val content = requireContext().contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            if (content != null) {
                val isWhitelist = currentTab == RulesTab.WHITELIST
                val count = app.configStore.importDomainsTxt(content, isWhitelist)
                Toast.makeText(requireContext(), "Imported $count rules", Toast.LENGTH_SHORT).show()
            }
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Import failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private val exportTxtLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val isWhitelist = currentTab == RulesTab.WHITELIST
            val text = app.configStore.exportDomainsTxt(isWhitelist)
            requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
            }
            Toast.makeText(requireContext(), "Exported TXT list", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Export failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentRulesBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        currentTheme = AppThemeCatalog.resolveEffective(requireContext(), app.configStore.current)

        binding.helpDomainRules.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.DOMAIN_RULES_TITLE, HelpDialog.DOMAIN_RULES_MSG)
        }
        binding.helpRewrites.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.REWRITES_TITLE, HelpDialog.REWRITES_MSG)
        }
        binding.helpAppControlTab.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.APP_CONTROL_TITLE, HelpDialog.APP_CONTROL_MSG)
        }

        binding.btnRefreshRules.setOnClickListener {
            app.configStore.pruneExpiredRules()
            if (currentTab == RulesTab.APPS) {
                appsLoaded = false
                loadInstalledApps()
            } else {
                renderCurrentData()
            }
            Toast.makeText(requireContext(), "List refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearRulesList.setOnClickListener {
            val cfg = app.configStore.current
            when (currentTab) {
                RulesTab.APPS -> {
                    val customCount = cfg.excludedPackages.size + cfg.blockedPackages.size + cfg.lightPackages.size + cfg.appCustomDnsMap.size
                    if (customCount == 0) {
                        Toast.makeText(requireContext(), "All apps already use default FULL mode", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(requireContext())
                        .setTitle("Reset All App Policies?")
                        .setMessage("Restore all apps to default FULL filtering and clear per-app custom DNS?")
                        .setPositiveButton("Reset") { _, _ ->
                            app.configStore.resetAllAppPolicies()
                            scheduleDebouncedVpnReload()
                            renderCurrentData()
                            Toast.makeText(requireContext(), "All app policies reset to FULL", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
                RulesTab.WHITELIST -> {
                    if (cfg.userWhitelist.isEmpty()) {
                        Toast.makeText(requireContext(), "Whitelist is already empty", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(requireContext())
                        .setTitle("Clear Whitelist?")
                        .setMessage("Delete all ${cfg.userWhitelist.size} whitelist rules?")
                        .setPositiveButton("Clear") { _, _ ->
                            app.configStore.clearWhitelist()
                            clearBulkSelection()
                            Toast.makeText(requireContext(), "Whitelist cleared", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
                RulesTab.BLACKLIST -> {
                    if (cfg.userBlacklist.isEmpty()) {
                        Toast.makeText(requireContext(), "Blacklist is already empty", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(requireContext())
                        .setTitle("Clear Blacklist?")
                        .setMessage("Delete all ${cfg.userBlacklist.size} blacklist rules?")
                        .setPositiveButton("Clear") { _, _ ->
                            app.configStore.clearBlacklist()
                            clearBulkSelection()
                            Toast.makeText(requireContext(), "Blacklist cleared", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
                RulesTab.REWRITES -> {
                    if (cfg.dnsRewrites.isEmpty()) {
                        Toast.makeText(requireContext(), "DNS Rewrites list is already empty", Toast.LENGTH_SHORT).show()
                        return@setOnClickListener
                    }
                    NullShieldDialogBuilder(requireContext())
                        .setTitle("Clear DNS Rewrites?")
                        .setMessage("Delete all ${cfg.dnsRewrites.size} local DNS rewrite entries?")
                        .setPositiveButton("Clear") { _, _ ->
                            app.configStore.clearRewrites()
                            Toast.makeText(requireContext(), "DNS rewrites cleared", Toast.LENGTH_SHORT).show()
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
            }
        }

        binding.btnToggleRuleOptions.setOnClickListener {
            ruleOptionsExpanded = !ruleOptionsExpanded
            binding.panelDomainRuleOptions.visibility = if (ruleOptionsExpanded) View.VISIBLE else View.GONE
            binding.btnToggleRuleOptions.text = if (ruleOptionsExpanded) "OPT ▴" else "OPT ▾"
        }

        binding.btnRefreshTempAllows.setOnClickListener {
            renderTempAllowBanner(app.domainEngine.tempAllowCount.value)
            Toast.makeText(requireContext(), "Temporary allows refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnOpenRuleTester.setOnClickListener { SiteAnalyzerDialog.show(requireContext(), app) }

        binding.helpRuleExpiry.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.RULE_EXPIRY_TITLE, HelpDialog.RULE_EXPIRY_MSG) }

        binding.btnRuleExpiry.setOnClickListener {
            selectedRuleExpiryDays = when (selectedRuleExpiryDays) { 0 -> 1; 1 -> 7; 7 -> 30; else -> 0 }
            binding.btnRuleExpiry.text = when (selectedRuleExpiryDays) { 1 -> "24H"; 7 -> "7D"; 30 -> "30D"; else -> "PERM" }
        }

        binding.etSearchDomainRules.doAfterTextChanged { txt ->
            ruleSearchQuery = txt?.toString()?.trim()?.lowercase(Locale.ROOT) ?: ""
            renderCurrentData()
        }

        binding.etSearchRewrites.doAfterTextChanged { txt ->
            rewriteSearchQuery = txt?.toString()?.trim()?.lowercase(Locale.ROOT) ?: ""
            renderCurrentData()
        }

        binding.btnBulkCancel.setOnClickListener { clearBulkSelection() }
        binding.btnBulkApply.setOnClickListener { handleBulkAction() }

        binding.btnClearTempAllows.setOnClickListener {
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear Temporary Allows?")
                .setMessage("Revoke all active temporary domain allows immediately?")
                .setPositiveButton("Clear") { _, _ ->
                    app.domainEngine.clearAllTemporaryAllows()
                    app.dnsCache.clear()
                    Toast.makeText(requireContext(), "Cleared all temporary allows", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.cardTempAllows.setOnClickListener { showActiveTempAllowsDialog() }

        domainAdapter = DomainRuleAdapter(
            themeProvider = { currentTheme },
            onEditNote = { rule ->
                if (selectedBulkRules.isNotEmpty()) toggleBulkRule(rule.domain) else showEditRuleNoteDialog(rule)
            },
            onLongClick = { rule -> toggleBulkRule(rule.domain) },
            onDelete = { rule ->
                if (currentTab == RulesTab.WHITELIST) app.configStore.removeWhitelist(rule.domain) else app.configStore.removeBlacklist(rule.domain)
            }
        )
        binding.rvDomainRules.layoutManager = LinearLayoutManager(requireContext())
        binding.rvDomainRules.adapter = domainAdapter

        rewriteAdapter = RewriteRuleAdapter(
            themeProvider = { currentTheme },
            onDelete = { rule -> app.configStore.removeRewrite(rule.domain) }
        )
        binding.rvRewrites.layoutManager = LinearLayoutManager(requireContext())
        binding.rvRewrites.adapter = rewriteAdapter

        appsAdapter = AppsAdapter(
            themeProvider = { currentTheme },
            onAppClick = { entry, currentPolicy ->
                if (selectedBulkApps.isNotEmpty()) toggleBulkApp(entry.packageName) else showAppPolicyPickerDialog(entry, currentPolicy)
            },
            onAppLongClick = { entry -> toggleBulkApp(entry.packageName) }
        )
        binding.rvApps.layoutManager = LinearLayoutManager(requireContext())
        binding.rvApps.itemAnimator = null
        binding.rvApps.adapter = appsAdapter

        binding.chipGroupRulesTab.setOnCheckedStateChangeListener { _, checkedIds ->
            currentTab = when (checkedIds.firstOrNull()) {
                R.id.chipTabBlacklist -> RulesTab.BLACKLIST
                R.id.chipTabRewrites -> RulesTab.REWRITES
                R.id.chipTabApps -> RulesTab.APPS
                else -> RulesTab.WHITELIST
            }
            clearBulkSelection()
            renderTabVisibility()
            renderCurrentData()
        }

        binding.btnAddDomain.setOnClickListener {
            val raw = binding.etAddDomain.text?.toString() ?: ""
            val note = binding.etAddDomainNote.text?.toString()?.trim() ?: ""
            val includeSub = binding.switchIncludeSubdomains.isChecked
            val expMs = if (selectedRuleExpiryDays > 0) System.currentTimeMillis() + selectedRuleExpiryDays * 86_400_000L else 0L
            val ok = if (currentTab == RulesTab.WHITELIST) {
                app.configStore.addWhitelist(raw, includeSub, note, expMs)
            } else {
                app.configStore.addBlacklist(raw, includeSub, note, expMs)
            }
            if (ok) {
                binding.etAddDomain.text?.clear()
                binding.etAddDomainNote.text?.clear()
            } else {
                Toast.makeText(
                    requireContext(),
                    "Invalid rule. Use domain.com, *wildcard*, or /regex/",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

        binding.btnAddRewrite.setOnClickListener {
            val dom = binding.etRewriteDomain.text?.toString() ?: ""
            val ip = binding.etRewriteIp.text?.toString() ?: ""
            if (app.configStore.addRewrite(dom, ip)) {
                binding.etRewriteDomain.text?.clear()
                binding.etRewriteIp.text?.clear()
                Toast.makeText(requireContext(), "DNS rewrite saved", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(requireContext(), "Enter a valid domain and IPv4/IPv6 address", Toast.LENGTH_SHORT).show()
            }
        }

        binding.btnImportTxt.setOnClickListener {
            importTxtLauncher.launch(arrayOf("text/plain", "*/*"))
        }

        binding.btnExportTxt.setOnClickListener {
            val name = if (currentTab == RulesTab.WHITELIST) "nullshield-whitelist.txt" else "nullshield-blacklist.txt"
            exportTxtLauncher.launch(name)
        }

        binding.etSearchApps.doAfterTextChanged { text ->
            appSearchQuery = text?.toString()?.trim()?.lowercase(Locale.ROOT) ?: ""
            renderAppsList()
        }

        binding.switchShowSystemApps.setOnCheckedChangeListener { _, isChecked ->
            showSystemApps = isChecked
            renderAppsList()
        }

        applyTheme(currentTheme)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val nextTheme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (nextTheme.id != currentTheme.id) {
                            currentTheme = nextTheme
                            applyTheme(nextTheme)
                        }
                        renderCurrentData()
                    }
                }
                launch {
                    app.domainEngine.tempAllowCount.collect { count ->
                        renderTempAllowBanner(count)
                    }
                }
            }
        }

        val embeddedMode = arguments?.getString(ARG_MODE)
        if (embeddedMode == MODE_APPS) {
            val dp = resources.displayMetrics.density
            binding.root.setPadding((16 * dp).toInt(), (4 * dp).toInt(), (16 * dp).toInt(), 0)
            binding.tvRulesTitle.text = "Per-App Control"
            binding.tvRulesTitle.textSize = 13f
            binding.scrollRulesTabs.visibility = View.GONE
            currentTab = RulesTab.APPS
            binding.chipGroupRulesTab.check(R.id.chipTabApps)
            renderTabVisibility()
            renderCurrentData()
        } else if (embeddedMode == MODE_RULES) {
            val dp = resources.displayMetrics.density
            binding.root.setPadding((16 * dp).toInt(), (4 * dp).toInt(), (16 * dp).toInt(), 0)
            binding.tvRulesTitle.text = "Custom Domain Rules"
            binding.tvRulesTitle.textSize = 13f
            binding.chipTabApps.visibility = View.GONE
            currentTab = RulesTab.WHITELIST
            binding.chipGroupRulesTab.check(R.id.chipTabWhitelist)
            renderTabVisibility()
            renderCurrentData()
        } else if (pendingOpenApps) {
            pendingOpenApps = false
            binding.chipGroupRulesTab.check(R.id.chipTabApps)
        } else {
            renderTabVisibility()
        }
    }

    private fun applyTheme(theme: AppThemeSpec) {
        ThemeStyler.applyToHierarchy(binding.root, theme, applyRootBackground = true)
        ThemeStyler.attachSearchClearButton(binding.etSearchDomainRules, theme)
        ThemeStyler.attachSearchClearButton(binding.etSearchRewrites, theme)
        ThemeStyler.attachSearchClearButton(binding.etSearchApps, theme)
        binding.tvTempAllowsInfo.setTextColor(theme.warning)
        binding.btnClearTempAllows.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnClearTempAllows.setTextColor(theme.textPrimary)
        binding.btnToggleRuleOptions.setTextColor(theme.textSecondary)
    }

    private fun scheduleDebouncedVpnReload() {
        vpnReloadJob?.cancel()
        val appCtx = requireContext().applicationContext
        vpnReloadJob = app.appScope.launch {
            delay(450L)
            NullShieldVpnService.reload(appCtx)
        }
    }

    private fun showEditRuleNoteDialog(rule: DomainRule) {
        val ctx = requireContext()
        val isWhitelist = currentTab == RulesTab.WHITELIST
        val input = EditText(ctx).apply {
            hint = "Optional comment (e.g. banking app, telemetry)"
            setText(rule.note)
            setSingleLine(true)
            setPadding(42, 28, 42, 28)
        }
        NullShieldDialogBuilder(ctx)
            .setTitle("Note · ${rule.domain}")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                app.configStore.updateRuleNote(rule.domain, isWhitelist, input.text?.toString() ?: "")
            }
            .setNeutralButton("Clear") { _, _ ->
                app.configStore.updateRuleNote(rule.domain, isWhitelist, "")
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showAppPolicyPickerDialog(entry: AppEntry, currentPolicy: AppDnsPolicy) {
        val ctx = requireContext()
        val supportsUid = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
        val options = listOf(
            StyledOptionItem(
                id = AppDnsPolicy.FILTER.name,
                title = "Full Filtering",
                description = "All active blocklists, CNAME cloaking & Anti-DoH",
                topBadge = "DEFAULT",
                topBadgeHighlight = true
            ),
            StyledOptionItem(
                id = AppDnsPolicy.LIGHT.name,
                title = "Light Filtering",
                description = if (supportsUid) "HaGeZi Multi Light (ads only) + User rules" else "Requires Android 10+",
                topBadge = "ADS ONLY"
            ),
            StyledOptionItem(
                id = AppDnsPolicy.BYPASS.name,
                title = "Bypass (Pass-through)",
                description = "Exclude this app completely from VPN tunnel",
                topBadge = "UNFILTERED"
            ),
            StyledOptionItem(
                id = AppDnsPolicy.BLOCK_ALL.name,
                title = "Block All DNS",
                description = if (supportsUid) "Kill-Switch: no DNS / internet access for this app" else "Requires Android 10+",
                topBadge = "KILL-SWITCH"
            ),
            StyledOptionItem(
                id = "__custom_dns__",
                title = "Per-App Custom DNS",
                subtitle = "Current: " + (app.configStore.current.appCustomDnsMap[entry.packageName]?.let { id ->
                    UpstreamPresets.allAvailable(app.configStore.current).firstOrNull { it.id == id }?.shortName
                } ?: "System Default"),
                isActionRow = true,
                actionHint = "EDIT",
                actionIconRes = R.drawable.ic_dns
            ),
            StyledOptionItem(
                id = "__watchlist__",
                title = if (entry.packageName in app.configStore.current.watchlistApps) "Unpin from Watchlist" else "Pin to Watchlist",
                description = "Receive alert whenever this app makes DNS requests",
                isActionRow = true,
                actionHint = if (entry.packageName in app.configStore.current.watchlistApps) "PINNED" else "OFF",
                actionIconRes = R.drawable.ic_warning
            )
        )

        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = currentTheme,
            title = entry.label,
            subtitle = entry.packageName,
            headerPill = "APP POLICY",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = currentPolicy.name,
            applyButtonText = "APPLY POLICY",
            onActionRowClick = { item ->
                when (item.id) {
                    "__custom_dns__" -> showPerAppDnsDialog(entry)
                    "__watchlist__" -> {
                        val added = app.configStore.toggleWatchlistApp(entry.packageName)
                        Toast.makeText(ctx, if (added) "Pinned ${entry.label} to Watchlist" else "Unpinned ${entry.label}", Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onApply = { chosen ->
                val nextPolicy = runCatching { AppDnsPolicy.valueOf(chosen.id) }.getOrDefault(AppDnsPolicy.FILTER)
                if (!supportsUid && (nextPolicy == AppDnsPolicy.LIGHT || nextPolicy == AppDnsPolicy.BLOCK_ALL)) {
                    Toast.makeText(ctx, "Light & Block All modes require Android 10 or newer", Toast.LENGTH_LONG).show()
                    return@showSingleChoice
                }
                applyAppPolicy(entry, nextPolicy)
            }
        )
    }

    private fun showPerAppDnsDialog(entry: AppEntry) {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val available = UpstreamPresets.allAvailable(cfg)
        val curId = cfg.appCustomDnsMap[entry.packageName] ?: ""
        val options = mutableListOf(StyledOptionItem("", "System Default DNS", description = "Use NullShield global primary DNS", topBadge = "DEFAULT"))
        available.forEach { p -> options.add(StyledOptionItem(p.id, p.shortName, subtitle = p.endpoint, topBadge = p.protocol.name)) }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = currentTheme, title = "Custom DNS · ${entry.label}", subtitle = "PER-APP UPSTREAM OVERRIDE",
            iconRes = R.drawable.ic_dns, options = options, selectedId = curId, applyButtonText = "SAVE DNS",
            onApply = { chosen ->
                app.configStore.setAppCustomDns(entry.packageName, chosen.id.ifBlank { null })
                Toast.makeText(ctx, "${entry.label} DNS: ${chosen.title}", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun toggleBulkRule(domain: String) {
        if (domain in selectedBulkRules) selectedBulkRules.remove(domain) else selectedBulkRules.add(domain)
        updateBulkBar(); renderCurrentData()
    }

    private fun toggleBulkApp(pkg: String) {
        if (pkg in selectedBulkApps) selectedBulkApps.remove(pkg) else selectedBulkApps.add(pkg)
        updateBulkBar(); renderCurrentData()
    }

    private fun clearBulkSelection() {
        selectedBulkRules.clear(); selectedBulkApps.clear()
        updateBulkBar(); renderCurrentData()
    }

    private fun updateBulkBar() {
        val count = if (currentTab == RulesTab.APPS) selectedBulkApps.size else selectedBulkRules.size
        if (count == 0) { binding.barBulkActions.visibility = View.GONE; return }
        binding.barBulkActions.visibility = View.VISIBLE
        binding.tvBulkCount.text = "$count selected"
        binding.btnBulkApply.text = if (currentTab == RulesTab.APPS) "SET POLICY" else "DELETE ($count)"
    }

    private fun handleBulkAction() {
        if (currentTab == RulesTab.APPS && selectedBulkApps.isNotEmpty()) {
            val pkgs = selectedBulkApps.toSet()
            val options = listOf(
                StyledOptionItem(AppDnsPolicy.FILTER.name, "Full Filtering", description = "Apply full blocklists to ${pkgs.size} apps"),
                StyledOptionItem(AppDnsPolicy.LIGHT.name, "Light Filtering", description = "Ads only for ${pkgs.size} apps"),
                StyledOptionItem(AppDnsPolicy.BYPASS.name, "Bypass VPN", description = "Exclude ${pkgs.size} apps from tunnel"),
                StyledOptionItem(AppDnsPolicy.BLOCK_ALL.name, "Block All DNS", description = "Kill-Switch for ${pkgs.size} apps")
            )
            StyledDialogHelper.showSingleChoice(
                context = requireContext(), theme = currentTheme, title = "Bulk App Policy (${pkgs.size})", subtitle = "APPLY TO SELECTED APPS",
                iconRes = R.drawable.ic_shield_filled, options = options, selectedId = AppDnsPolicy.LIGHT.name, applyButtonText = "APPLY ALL",
                onApply = { chosen ->
                    val pol = runCatching { AppDnsPolicy.valueOf(chosen.id) }.getOrDefault(AppDnsPolicy.FILTER)
                    app.configStore.bulkSetAppPolicy(pkgs, pol)
                    if (pol == AppDnsPolicy.BYPASS) scheduleDebouncedVpnReload()
                    if (pol == AppDnsPolicy.LIGHT && !app.domainEngine.hasLightDatabaseOnDisk()) {
                        app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
                    }
                    Toast.makeText(requireContext(), "Updated ${pkgs.size} apps -> ${pol.name}", Toast.LENGTH_SHORT).show()
                    clearBulkSelection()
                }
            )
        } else if (selectedBulkRules.isNotEmpty()) {
            val doms = selectedBulkRules.toSet()
            app.configStore.bulkDeleteRules(doms, currentTab == RulesTab.WHITELIST)
            Toast.makeText(requireContext(), "Deleted ${doms.size} rules", Toast.LENGTH_SHORT).show()
            clearBulkSelection()
        }
    }

    private fun applyAppPolicy(entry: AppEntry, nextPolicy: AppDnsPolicy) {
        val prevPolicy = app.configStore.getAppPolicy(entry.packageName)
        if (prevPolicy == nextPolicy) return
        app.configStore.setAppPolicy(entry.packageName, nextPolicy)
        if (prevPolicy == AppDnsPolicy.BYPASS || nextPolicy == AppDnsPolicy.BYPASS) {
            scheduleDebouncedVpnReload()
        }
        if (nextPolicy == AppDnsPolicy.LIGHT && !app.domainEngine.hasLightDatabaseOnDisk()) {
            Toast.makeText(requireContext(), "${entry.label}: Light mode ON — downloading HaGeZi Multi Light…", Toast.LENGTH_LONG).show()
            app.appScope.launch {
                app.listSyncManager.syncLightDatabase(forceDownload = true)
            }
            return
        }
        val msg = when (nextPolicy) {
            AppDnsPolicy.FILTER -> "${entry.label}: Full DNS filtering"
            AppDnsPolicy.LIGHT -> "${entry.label}: Light ad filtering (HaGeZi Multi Light)"
            AppDnsPolicy.BYPASS -> "${entry.label}: Full pass-through (Bypass VPN)"
            AppDnsPolicy.BLOCK_ALL -> "${entry.label}: DNS Kill-Switch ON (all blocked)"
        }
        Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show()
    }

    fun openAppsTab() {
        if (_binding == null) {
            pendingOpenApps = true
            return
        }
        binding.chipGroupRulesTab.check(R.id.chipTabApps)
    }

    private fun renderTempAllowBanner(count: Int) {
        val show = count > 0 && currentTab == RulesTab.WHITELIST
        binding.cardTempAllows.visibility = if (show) View.VISIBLE else View.GONE
        if (show) {
            binding.tvTempAllowsInfo.text = "$count temporary allow(s) active · Tap to inspect"
        }
    }

    private fun showActiveTempAllowsDialog() {
        val active = app.domainEngine.getActiveTemporaryAllows()
        if (active.isEmpty()) return
        val now = System.currentTimeMillis()
        val msg = active.joinToString("\n") { item ->
            val mins = ((item.expiresAtMs - now) / 60_000L).coerceAtLeast(0L) + 1L
            "• ${item.domain} (${mins}m left)"
        }
        NullShieldDialogBuilder(requireContext())
            .setTitle("Active Temporary Allows")
            .setMessage(msg)
            .setPositiveButton("Close", null)
            .setNeutralButton("Clear All") { _, _ ->
                app.domainEngine.clearAllTemporaryAllows()
                app.dnsCache.clear()
            }
            .show()
    }

    private fun renderTabVisibility() {
        binding.panelDomainRules.visibility =
            if (currentTab == RulesTab.WHITELIST || currentTab == RulesTab.BLACKLIST) View.VISIBLE else View.GONE
        binding.panelRewrites.visibility = if (currentTab == RulesTab.REWRITES) View.VISIBLE else View.GONE
        binding.panelApps.visibility = if (currentTab == RulesTab.APPS) View.VISIBLE else View.GONE
        renderTempAllowBanner(app.domainEngine.tempAllowCount.value)

        if (currentTab == RulesTab.APPS && !appsLoaded) {
            loadInstalledApps()
        } else if (currentTab == RulesTab.WHITELIST) {
            binding.tvRulePriorityHint.text = "Priority #1: Whitelist supports domains, *wildcards*, and /regex/."
        } else if (currentTab == RulesTab.BLACKLIST) {
            binding.tvRulePriorityHint.text = "Priority #2: Blacklist supports domains, *wildcards*, and /regex/."
        }
    }

    private fun renderCurrentData() {
        val cfg = app.configStore.current
        val tid = currentTheme.id
        when (currentTab) {
            RulesTab.WHITELIST -> {
                val filtered = cfg.userWhitelist.filter { ruleSearchQuery.isEmpty() || it.domain.contains(ruleSearchQuery, true) || it.note.contains(ruleSearchQuery, true) }
                domainAdapter.submitList(filtered.map { DomainRowModel(it, tid, it.domain in selectedBulkRules) })
                binding.tvEmptyRules.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.BLACKLIST -> {
                val filtered = cfg.userBlacklist.filter { ruleSearchQuery.isEmpty() || it.domain.contains(ruleSearchQuery, true) || it.note.contains(ruleSearchQuery, true) }
                domainAdapter.submitList(filtered.map { DomainRowModel(it, tid, it.domain in selectedBulkRules, isBlacklist = true) })
                binding.tvEmptyRules.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.REWRITES -> {
                val filtered = cfg.dnsRewrites.filter {
                    rewriteSearchQuery.isEmpty() ||
                        it.domain.contains(rewriteSearchQuery, true) ||
                        it.targetIp.contains(rewriteSearchQuery, true)
                }
                rewriteAdapter.submitList(filtered.map { RewriteRowModel(it, tid) })
                binding.tvEmptyRewrites.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.APPS -> {
                binding.tvExcludedAppsCount.text = "${cfg.lightPackages.size} light · ${cfg.excludedPackages.size} bypassed · ${cfg.blockedPackages.size} blocked"
                renderAppsList()
            }
        }
    }

    private fun loadInstalledApps() {
        binding.pbAppsLoading.visibility = View.VISIBLE
        viewLifecycleOwner.lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val pm = requireContext().packageManager
                val selfPkg = requireContext().packageName
                val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                apps.filter { it.packageName != selfPkg }
                    .map { info ->
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        val hasLauncher = pm.getLaunchIntentForPackage(info.packageName) != null
                        val isHeadlessSys = isSys && !hasLauncher
                        AppEntry(
                            packageName = info.packageName,
                            label = pm.getApplicationLabel(info).toString(),
                            isHeadlessSystem = isHeadlessSys,
                            icon = pm.getApplicationIcon(info)
                        )
                    }
                    .sortedBy { it.label.lowercase(Locale.ROOT) }
            }
            if (_binding == null) return@launch
            installedApps = loaded
            appsLoaded = true
            binding.pbAppsLoading.visibility = View.GONE
            renderAppsList()
        }
    }

    private fun renderAppsList() {
        if (!appsLoaded) return
        val cfg = app.configStore.current
        val excluded = cfg.excludedPackages
        val light = cfg.lightPackages
        val blocked = cfg.blockedPackages
        val tid = currentTheme.id
        binding.tvExcludedAppsCount.text = "${light.size} light · ${excluded.size} bypassed · ${blocked.size} blocked"

        val filtered = installedApps.asSequence()
            .filter { entry ->
                val hasCustom = entry.packageName in excluded || entry.packageName in light || entry.packageName in blocked
                val sysOk = showSystemApps || !entry.isHeadlessSystem || hasCustom
                val queryOk = appSearchQuery.isEmpty() ||
                    entry.label.lowercase(Locale.ROOT).contains(appSearchQuery) ||
                    entry.packageName.lowercase(Locale.ROOT).contains(appSearchQuery)
                sysOk && queryOk
            }
            .map { entry ->
                val policy = when {
                    entry.packageName in blocked -> AppDnsPolicy.BLOCK_ALL
                    entry.packageName in excluded -> AppDnsPolicy.BYPASS
                    entry.packageName in light -> AppDnsPolicy.LIGHT
                    else -> AppDnsPolicy.FILTER
                }
                AppRowModel(entry, policy, tid)
            }
            .sortedWith(
                compareByDescending<AppRowModel> {
                    when (it.policy) {
                        AppDnsPolicy.BLOCK_ALL -> 3
                        AppDnsPolicy.BYPASS -> 2
                        AppDnsPolicy.LIGHT -> 1
                        AppDnsPolicy.FILTER -> 0
                    }
                }.thenBy { it.entry.label.lowercase(Locale.ROOT) }
            )
            .toList()

        appsAdapter.submitList(filtered)
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class DomainRuleAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val onEditNote: (DomainRule) -> Unit,
        private val onLongClick: (DomainRule) -> Unit,
        private val onDelete: (DomainRule) -> Unit
    ) : ListAdapter<DomainRowModel, DomainRuleAdapter.VH>(DIFF) {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemDomainRuleBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = getItem(position)
            val rule = row.rule
            val ctx = holder.binding.root.context
            val theme = themeProvider()
            holder.binding.root.background = if (row.isSelected) {
                ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, theme.accent, 0.22f), theme.accent)
            } else {
                if (theme.isEditorial) ThemeStyler.editorialRowDividerDrawable(ctx, theme) else ThemeStyler.cardDrawable(ctx, theme)
            }
            holder.binding.tvRuleDomain.setTextColor(if (row.isBlacklist) theme.danger else theme.textPrimary)
            holder.binding.tvRuleScope.setTextColor(theme.textSecondary)
            holder.binding.btnDeleteRule.setColorFilter(theme.textSecondary)

            when (rule.matchType) {
                RuleMatchType.EXACT -> {
                    holder.binding.tvRuleDomain.text = rule.domain
                    holder.binding.tvRuleScope.text = "Exact domain only"
                }
                RuleMatchType.SUBDOMAIN -> {
                    holder.binding.tvRuleDomain.text = "*.${rule.domain}"
                    holder.binding.tvRuleScope.text = "Domain + all subdomains"
                }
                RuleMatchType.WILDCARD -> {
                    holder.binding.tvRuleDomain.text = rule.domain
                    holder.binding.tvRuleScope.text = "Wildcard pattern"
                }
                RuleMatchType.REGEX -> {
                    holder.binding.tvRuleDomain.text = "/${rule.domain}/"
                    holder.binding.tvRuleScope.text = "Regex pattern"
                }
            }
            if (rule.note.isNotBlank()) {
                holder.binding.tvRuleNote.visibility = View.VISIBLE
                holder.binding.tvRuleNote.text = "Note: ${rule.note}"
                holder.binding.tvRuleNote.setTextColor(theme.info)
            } else {
                holder.binding.tvRuleNote.visibility = View.GONE
            }
            if (rule.expiresAtMs > 0L) {
                val remHrs = ((rule.expiresAtMs - System.currentTimeMillis()).coerceAtLeast(0L) / 3_600_000L)
                val expLabel = if (remHrs >= 24L) "${remHrs / 24L}d left" else "${remHrs.coerceAtLeast(1L)}h left"
                holder.binding.tvRuleScope.text = "${holder.binding.tvRuleScope.text} · Expires ($expLabel)"
            }
            holder.binding.root.setOnClickListener { onEditNote(rule) }
            holder.binding.root.setOnLongClickListener { onLongClick(rule); true }
            holder.binding.btnDeleteRule.setOnClickListener { onDelete(rule) }
        }

        class VH(val binding: ItemDomainRuleBinding) : RecyclerView.ViewHolder(binding.root)

        companion object {
            private val DIFF = object : DiffUtil.ItemCallback<DomainRowModel>() {
                override fun areItemsTheSame(a: DomainRowModel, b: DomainRowModel): Boolean =
                    a.rule.domain == b.rule.domain && a.rule.matchType == b.rule.matchType

                override fun areContentsTheSame(a: DomainRowModel, b: DomainRowModel): Boolean = a == b
            }
        }
    }

    private class RewriteRuleAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val onDelete: (DnsRewriteRule) -> Unit
    ) : ListAdapter<RewriteRowModel, RewriteRuleAdapter.VH>(DIFF) {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemRewriteRuleBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = getItem(position)
            val rule = row.rule
            val ctx = holder.binding.root.context
            val theme = themeProvider()
            holder.binding.root.background = if (theme.isEditorial) ThemeStyler.editorialRowDividerDrawable(ctx, theme) else ThemeStyler.cardDrawable(ctx, theme)
            holder.binding.tvRewriteDomain.text = rule.domain
            holder.binding.tvRewriteDomain.setTextColor(theme.textPrimary)
            holder.binding.tvRewriteTargetIp.text = "-> ${rule.targetIp}"
            holder.binding.tvRewriteTargetIp.setTextColor(if (theme.isEditorial) theme.info else theme.accentSecondary)
            holder.binding.btnDeleteRewrite.setColorFilter(theme.textSecondary)
            holder.binding.btnDeleteRewrite.setOnClickListener { onDelete(rule) }
        }

        class VH(val binding: ItemRewriteRuleBinding) : RecyclerView.ViewHolder(binding.root)

        companion object {
            private val DIFF = object : DiffUtil.ItemCallback<RewriteRowModel>() {
                override fun areItemsTheSame(a: RewriteRowModel, b: RewriteRowModel): Boolean =
                    a.rule.domain == b.rule.domain

                override fun areContentsTheSame(a: RewriteRowModel, b: RewriteRowModel): Boolean = a == b
            }
        }
    }

    private class AppsAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val onAppClick: (AppEntry, AppDnsPolicy) -> Unit,
        private val onAppLongClick: (AppEntry) -> Unit
    ) : ListAdapter<AppRowModel, AppsAdapter.VH>(DIFF) {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = getItem(position)
            val entry = row.entry
            val policy = row.policy
            val ctx = holder.binding.root.context
            val theme = themeProvider()

            holder.binding.root.background = if (theme.isEditorial) ThemeStyler.editorialRowDividerDrawable(ctx, theme) else ThemeStyler.cardDrawable(ctx, theme)
            holder.binding.ivAppIcon.setImageDrawable(entry.icon)
            holder.binding.tvAppName.text = entry.label
            holder.binding.tvAppName.setTextColor(
                if (policy == AppDnsPolicy.BLOCK_ALL) theme.danger else theme.textPrimary
            )
            holder.binding.tvAppPackage.text = entry.packageName
            holder.binding.tvAppPackage.setTextColor(theme.textSecondary)

            when (policy) {
                AppDnsPolicy.FILTER -> {
                    holder.binding.btnAppPolicy.text = "FULL"
                    holder.binding.btnAppPolicy.background = ThemeStyler.pillDrawable(ctx, theme)
                    holder.binding.btnAppPolicy.setTextColor(theme.textSecondary)
                }
                AppDnsPolicy.LIGHT -> {
                    holder.binding.btnAppPolicy.text = "LIGHT"
                    val bg = ColorUtils.blendARGB(theme.surface, theme.info, if (theme.isLight) 0.14f else 0.22f)
                    holder.binding.btnAppPolicy.background = ThemeStyler.pillDrawable(ctx, theme, bg, theme.info)
                    holder.binding.btnAppPolicy.setTextColor(theme.info)
                }
                AppDnsPolicy.BYPASS -> {
                    holder.binding.btnAppPolicy.text = "BYPASS"
                    val bg = ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.14f else 0.20f)
                    holder.binding.btnAppPolicy.background = ThemeStyler.pillDrawable(ctx, theme, bg, theme.accent)
                    holder.binding.btnAppPolicy.setTextColor(theme.accent)
                }
                AppDnsPolicy.BLOCK_ALL -> {
                    holder.binding.btnAppPolicy.text = "BLOCK ALL"
                    val bg = ColorUtils.blendARGB(theme.surface, theme.danger, if (theme.isLight) 0.14f else 0.20f)
                    holder.binding.btnAppPolicy.background = ThemeStyler.pillDrawable(ctx, theme, bg, theme.danger)
                    holder.binding.btnAppPolicy.setTextColor(theme.danger)
                }
            }

            if (row.isSelected) {
                holder.binding.root.background = ThemeStyler.pillDrawable(ctx, theme, ColorUtils.blendARGB(theme.surface, theme.accent, 0.22f), theme.accent)
            }
            holder.binding.root.setOnLongClickListener { onAppLongClick(entry); true }
            val openPicker = View.OnClickListener { onAppClick(entry, policy) }
            holder.binding.root.setOnClickListener(openPicker)
            holder.binding.btnAppPolicy.setOnClickListener(openPicker)
        }

        class VH(val binding: ItemAppEntryBinding) : RecyclerView.ViewHolder(binding.root)

        companion object {
            private val DIFF = object : DiffUtil.ItemCallback<AppRowModel>() {
                override fun areItemsTheSame(a: AppRowModel, b: AppRowModel): Boolean =
                    a.entry.packageName == b.entry.packageName

                override fun areContentsTheSame(a: AppRowModel, b: AppRowModel): Boolean =
                    a.policy == b.policy && a.entry.label == b.entry.label && a.themeId == b.themeId
            }
        }
    }

    companion object {
        private const val ARG_MODE = "embedded_mode"
        private const val MODE_APPS = "apps"
        private const val MODE_RULES = "rules"

        fun newEmbeddedApps(): RulesFragment = RulesFragment().apply {
            arguments = Bundle().apply { putString(ARG_MODE, MODE_APPS) }
        }

        fun newEmbeddedRules(): RulesFragment = RulesFragment().apply {
            arguments = Bundle().apply { putString(ARG_MODE, MODE_RULES) }
        }
    }
}
