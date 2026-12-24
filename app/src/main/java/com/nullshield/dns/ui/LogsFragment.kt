package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.util.LruCache
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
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
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.databinding.FragmentLogsBinding
import com.nullshield.dns.databinding.ItemLogEntryBinding
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.launch
import java.net.URL
import java.net.InetAddress
import java.net.HttpURLConnection
import org.json.JSONObject
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Dispatchers
import com.google.android.material.snackbar.Snackbar
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class LogsFragment : Fragment() {

    private enum class LogFilter { ALL, BLOCKED, ALLOWED, URLS }
    private enum class GroupMode { LIVE, GROUPED, ROOT }
    private enum class QuickFilter(val label: String) { NONE("ALL+"), NEW_ONLY("NEW"), SLOW(">150ms"), CNAME("CNAME"), TLD("TLD"), SCREEN_OFF("OFF-SCR"), PINNED("PIN") }

    private data class DisplayRow(
        val key: String,
        val displayDomain: String,
        val targetDomain: String,
        val entry: DnsLogEntry,
        val groupCount: Int,
        val subdomainCount: Int,
        val isRootGroup: Boolean,
        val isFirstSeen: Boolean,
        val themeId: String
    )

    private var _binding: FragmentLogsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentFilter = LogFilter.ALL
    private var pendingExternalFilter: LogFilter? = null
    private var groupMode = GroupMode.LIVE
    private var quickFilter = QuickFilter.NONE
    private var exportAsCsv = true
    private var selectedAppPkg: String = ""
    private var searchQuery = ""
    private var allEntries: List<DnsLogEntry> = emptyList()
    private var lastFilteredRaw: List<DnsLogEntry> = emptyList()
    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)

    private val iconCache = LruCache<String, Drawable>(64)
    private lateinit var adapter: LogAdapter

    private val exportLogsLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val text = buildExportPayload(lastFilteredRaw, exportAsCsv)
            requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
            }
            val fmt = if (exportAsCsv) "CSV" else "TXT"
            Toast.makeText(requireContext(), "Exported ${lastFilteredRaw.size} entries ($fmt)", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Export failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentLogsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        currentTheme = AppThemeCatalog.resolveEffective(requireContext(), app.configStore.current)

        adapter = LogAdapter(
            themeProvider = { currentTheme },
            iconResolver = { pkg -> resolveIcon(pkg) },
            onQuickAction = { row ->
                val includeSub = row.isRootGroup
                val target = row.targetDomain
                val prevAction = row.entry.action
                val prevReason = row.entry.reason
                val label = if (includeSub) "*.$target" else target
                if (prevAction == DnsAction.BLOCKED) {
                    app.configStore.addWhitelist(target, includeSubdomains = includeSub)
                    app.activityLog.reclassifyDomain(target, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = includeSub)
                    Snackbar.make(binding.root, "Allowed: $label", Snackbar.LENGTH_LONG)
                        .setAction("UNDO") {
                            app.configStore.removeWhitelist(target)
                            app.activityLog.reclassifyDomain(target, prevAction, prevReason, includeSubdomains = includeSub)
                        }.show()
                } else {
                    app.domainEngine.removeTemporaryAllow(target, includeSubdomains = includeSub)
                    app.configStore.addBlacklist(target, includeSubdomains = includeSub)
                    app.activityLog.reclassifyDomain(target, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = includeSub)
                    Snackbar.make(binding.root, "Blocked: $label", Snackbar.LENGTH_LONG)
                        .setAction("UNDO") {
                            app.configStore.removeBlacklist(target)
                            app.activityLog.reclassifyDomain(target, prevAction, prevReason, includeSubdomains = includeSub)
                        }.show()
                }
            },
            onRowClick = { row -> showDomainOptionsDialog(row) }
        )

        binding.rvActivityLog.layoutManager = LinearLayoutManager(requireContext())
        binding.rvActivityLog.itemAnimator = null
        binding.rvActivityLog.adapter = adapter

        binding.etSearchLog.doAfterTextChanged { text ->
            searchQuery = text?.toString()?.trim()?.lowercase(Locale.ROOT) ?: ""
            applyFilter()
        }

        binding.chipGroupFilter.setOnCheckedStateChangeListener { _, checkedIds ->
            val id = checkedIds.firstOrNull()
            currentFilter = when (id) {
                R.id.chipFilterBlocked -> LogFilter.BLOCKED
                R.id.chipFilterAllowed -> LogFilter.ALLOWED
                R.id.chipFilterUrls -> LogFilter.URLS
                else -> LogFilter.ALL
            }
            applyFilter()
        }

        binding.btnToggleGrouped.setOnClickListener {
            groupMode = when (groupMode) {
                GroupMode.LIVE -> GroupMode.GROUPED
                GroupMode.GROUPED -> GroupMode.ROOT
                GroupMode.ROOT -> GroupMode.LIVE
            }
            updateGroupButtonLabel()
            applyFilter()
        }

        binding.btnExportLogs.setOnClickListener {
            if (lastFilteredRaw.isEmpty()) {
                Toast.makeText(requireContext(), "No log entries to export", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val options = listOf(
                StyledOptionItem("csv", "Export as CSV", description = "Spreadsheet-ready columns (timestamp, domain, action, app)", topBadge = ".CSV", topBadgeHighlight = true),
                StyledOptionItem("txt", "Export as TXT", description = "Human-readable plain text log", topBadge = ".TXT")
            )
            StyledDialogHelper.showSingleChoice(
                context = requireContext(),
                theme = currentTheme,
                title = "Export DNS Logs",
                subtitle = "${lastFilteredRaw.size} FILTERED ENTRIES",
                iconRes = R.drawable.ic_nav_logs,
                options = options,
                selectedId = if (exportAsCsv) "csv" else "txt",
                instantSelect = true,
                cancelButtonText = "Cancel",
                onApply = { chosen ->
                    exportAsCsv = (chosen.id == "csv")
                    val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
                    val ext = if (exportAsCsv) "csv" else "txt"
                    exportLogsLauncher.launch("nullshield-logs-$stamp.$ext")
                }
            )
        }

        binding.btnFilterApp.setOnClickListener { showAppFilterDialog() }
        binding.btnLogLegend.setOnClickListener { BadgeLegendDialog.show(requireContext(), currentTheme) }

        binding.helpLogsHeader.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.LOGS_HEADER_TITLE, HelpDialog.LOGS_HEADER_MSG) }
        binding.helpLogQuickFilter.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.LOGS_QUICK_FILTER_TITLE, HelpDialog.LOGS_QUICK_FILTER_MSG) }

        binding.btnRefreshLogs.setOnClickListener {
            app.activityLog.forceRefreshFlows()
            applyFilter()
            Toast.makeText(requireContext(), "Logs refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnLogQuickFilter.setOnClickListener {
            val all = QuickFilter.entries
            quickFilter = all[(quickFilter.ordinal + 1) % all.size]
            binding.btnLogQuickFilter.text = quickFilter.label
            binding.btnLogQuickFilter.setTextColor(if (quickFilter == QuickFilter.NONE) currentTheme.textSecondary else currentTheme.accent)
            applyFilter()
        }

        binding.btnClearLog.setOnClickListener {
            if (allEntries.isEmpty()) {
                Toast.makeText(requireContext(), "Log is already empty", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear DNS Logs?")
                .setMessage("Remove all ${allEntries.size} entries from the live DNS log buffer?")
                .setPositiveButton("Clear") { _, _ ->
                    app.activityLog.clearLog()
                    Toast.makeText(requireContext(), "DNS logs cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        applyTheme(currentTheme)
        updateGroupButtonLabel()

        pendingExternalFilter?.let { ext ->
            pendingExternalFilter = null
            applyExternalFilter(ext == LogFilter.BLOCKED)
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val nextTheme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
                        if (nextTheme.id != currentTheme.id) {
                            currentTheme = nextTheme
                            applyTheme(nextTheme)
                            applyFilter()
                        }
                    }
                }
                launch {
                    app.activityLog.entries.collect { entries ->
                        allEntries = entries
                        binding.tvLogCount.text = "${entries.size} / ${app.activityLog.getCapacity()}"
                        applyFilter()
                    }
                }
            }
        }
    }

    private fun updateGroupButtonLabel() {
        binding.btnToggleGrouped.text = when (groupMode) {
            GroupMode.LIVE -> "LIVE"
            GroupMode.GROUPED -> "GROUPED"
            GroupMode.ROOT -> "ROOT"
        }
        binding.btnToggleGrouped.setTextColor(
            when (groupMode) {
                GroupMode.LIVE -> currentTheme.textPrimary
                GroupMode.GROUPED -> currentTheme.accent
                GroupMode.ROOT -> currentTheme.info
            }
        )
    }

    fun applyExternalFilter(blockedOnly: Boolean) {
        val target = if (blockedOnly) LogFilter.BLOCKED else LogFilter.ALL
        if (_binding == null) {
            pendingExternalFilter = target
            return
        }
        selectedAppPkg = ""
        binding.btnFilterApp.text = "APP: ALL"
        val chipId = if (blockedOnly) R.id.chipFilterBlocked else R.id.chipFilterAll
        binding.chipGroupFilter.check(chipId)
        currentFilter = target
        applyFilter()
    }

    private fun applyTheme(theme: AppThemeSpec) {
        ThemeStyler.applyToHierarchy(binding.root, theme, applyRootBackground = true)
        ThemeStyler.attachSearchClearButton(binding.etSearchLog, theme)
        binding.btnToggleGrouped.background = ThemeStyler.pillDrawable(requireContext(), theme)
        updateGroupButtonLabel()
        binding.btnExportLogs.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnExportLogs.setTextColor(theme.info)
        binding.btnFilterApp.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnFilterApp.setTextColor(theme.info)
        binding.btnLogLegend.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnLogLegend.setTextColor(if (theme.isLight) 0xFF0284C7.toInt() else 0xFF38BDF8.toInt())
        binding.tvLogCount.setTextColor(theme.textSecondary)
        binding.tvEmptyActivity.setTextColor(theme.textSecondary)
    }

    override fun onResume() {
        super.onResume()
        app.activityLog.forceRefreshFlows()
    }

    private fun resolveIcon(pkg: String): Drawable? {
        if (pkg.isBlank() || pkg == "android") return null
        iconCache.get(pkg)?.let { return it }
        return try {
            val d = requireContext().packageManager.getApplicationIcon(pkg)
            iconCache.put(pkg, d)
            d
        } catch (_: Exception) {
            null
        }
    }

    private fun showAppFilterDialog() {
        val seenApps = LinkedHashMap<String, String>()
        for (e in allEntries) {
            if (e.appPackage.isNotBlank()) {
                seenApps[e.appPackage] = e.appLabel.ifBlank { e.appPackage }
            }
        }
        val sortedApps = seenApps.entries.sortedBy { it.value.lowercase(Locale.ROOT) }
        val options = ArrayList<StyledOptionItem>(sortedApps.size + 1).apply {
            add(StyledOptionItem("", "All Apps", description = "Show DNS traffic from every application"))
            sortedApps.forEach { (pkg, label) ->
                add(StyledOptionItem(pkg, label, subtitle = pkg))
            }
        }

        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = currentTheme,
            title = "Filter Logs by App",
            subtitle = "${sortedApps.size} APPS SEEN",
            iconRes = R.drawable.ic_nav_rules,
            options = options,
            selectedId = selectedAppPkg,
            instantSelect = true,
            cancelButtonText = "Cancel",
            onApply = { chosen ->
                selectedAppPkg = chosen.id
                binding.btnFilterApp.text = if (chosen.id.isBlank()) "APP: ALL" else chosen.title
                applyFilter()
            }
        )
    }

    private fun applyFilter() {
        val filtered = allEntries.filter { entry ->
            val matchesTab = when (currentFilter) {
                LogFilter.ALL -> true
                LogFilter.BLOCKED -> entry.action == DnsAction.BLOCKED
                LogFilter.ALLOWED -> entry.action == DnsAction.ALLOWED
                LogFilter.URLS -> entry.queryType == "A" || entry.queryType == "AAAA" || entry.queryType == "HTTPS" || entry.queryType == "CNAME"
            }
            val matchesApp = selectedAppPkg.isBlank() || entry.appPackage == selectedAppPkg
            val matchesQuery = searchQuery.isEmpty() ||
                entry.domain.contains(searchQuery) ||
                entry.appLabel.lowercase(Locale.ROOT).contains(searchQuery) ||
                entry.appPackage.lowercase(Locale.ROOT).contains(searchQuery)
            val matchesQuick = when (quickFilter) {
                QuickFilter.NONE -> true
                QuickFilter.NEW_ONLY -> entry.isFirstSeen
                QuickFilter.SLOW -> entry.latencyMs >= 150L
                QuickFilter.CNAME -> entry.reason == DnsReason.CNAME_CLOAK
                QuickFilter.TLD -> entry.reason == DnsReason.TLD_BLOCK
                QuickFilter.SCREEN_OFF -> entry.isScreenOff
                QuickFilter.PINNED -> entry.isWatchlisted
            }
            matchesTab && matchesApp && matchesQuery && matchesQuick
        }
        lastFilteredRaw = filtered
        val tid = currentTheme.id

        val effectiveMode = if (currentFilter == LogFilter.URLS && groupMode == GroupMode.LIVE) GroupMode.GROUPED else groupMode
        val rows: List<DisplayRow> = when (effectiveMode) {
            GroupMode.LIVE -> filtered.map {
                DisplayRow(
                    key = "live:${it.id}",
                    displayDomain = it.domain,
                    targetDomain = it.domain,
                    entry = it,
                    groupCount = 1,
                    subdomainCount = 1,
                    isRootGroup = false,
                    isFirstSeen = it.isFirstSeen,
                    themeId = tid
                )
            }
            GroupMode.GROUPED -> {
                val map = LinkedHashMap<String, Triple<DnsLogEntry, Int, Boolean>>()
                for (e in filtered) {
                    val key = "${e.domain}|${e.action.name}"
                    val prev = map[key]
                    if (prev == null) {
                        map[key] = Triple(e, 1, e.isFirstSeen)
                    } else {
                        map[key] = Triple(prev.first, prev.second + 1, prev.third || e.isFirstSeen)
                    }
                }
                map.entries
                    .sortedByDescending { it.value.second }
                    .map {
                        val e = it.value.first
                        DisplayRow(
                            key = "grp:${it.key}",
                            displayDomain = e.domain,
                            targetDomain = e.domain,
                            entry = e,
                            groupCount = it.value.second,
                            subdomainCount = 1,
                            isRootGroup = false,
                            isFirstSeen = it.value.third,
                            themeId = tid
                        )
                    }
            }
            GroupMode.ROOT -> {
                class RootAcc(val first: DnsLogEntry, var count: Int, val subs: HashSet<String>, var anyNew: Boolean)
                val map = LinkedHashMap<String, RootAcc>()
                for (e in filtered) {
                    val root = DomainEngine.extractRootDomain(e.domain).ifBlank { e.domain }
                    val key = "$root|${e.action.name}"
                    val acc = map[key]
                    if (acc == null) {
                        val set = HashSet<String>().apply { add(e.domain) }
                        map[key] = RootAcc(e, 1, set, e.isFirstSeen)
                    } else {
                        acc.count++
                        acc.subs.add(e.domain)
                        if (e.isFirstSeen) acc.anyNew = true
                    }
                }
                map.entries
                    .sortedByDescending { it.value.count }
                    .map { (k, acc) ->
                        val root = k.substringBefore("|")
                        DisplayRow(
                            key = "root:$k",
                            displayDomain = "*.$root",
                            targetDomain = root,
                            entry = acc.first,
                            groupCount = acc.count,
                            subdomainCount = acc.subs.size,
                            isRootGroup = true,
                            isFirstSeen = acc.anyNew,
                            themeId = tid
                        )
                    }
            }
        }

        adapter.submitList(rows)
        binding.tvEmptyActivity.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun buildExportPayload(entries: List<DnsLogEntry>, asCsv: Boolean): String {
        val tsFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            if (asCsv) {
                appendLine("timestamp,domain,type,action,reason,latency_ms,first_seen,app_label,app_package")
                for (e in entries) {
                    val ts = tsFmt.format(Date(e.timestampMs))
                    val safeApp = e.appLabel.replace(",", " ")
                    appendLine("$ts,${e.domain},${e.queryType},${e.action.name},${e.reason.name},${e.latencyMs},${e.isFirstSeen},$safeApp,${e.appPackage}")
                }
            } else {
                appendLine("# NullShield DNS Activity Log Export")
                for (e in entries) {
                    val ts = tsFmt.format(Date(e.timestampMs))
                    val appPart = if (e.appLabel.isNotBlank()) " [${e.appLabel}]" else ""
                    val newPart = if (e.isFirstSeen) " [NEW]" else ""
                    appendLine("$ts  ${e.action.name}  ${e.queryType}  ${e.domain}$newPart$appPart  (${e.reason.name}, ${e.latencyMs}ms)")
                }
            }
        }
    }

    private fun showDomainOptionsDialog(row: DisplayRow) {
        val entry = row.entry
        val domain = row.targetDomain
        val rootDomain = DomainEngine.extractRootDomain(domain).ifBlank { domain }
        val hasControllableApp = entry.appPackage.isNotBlank() && entry.appPackage != "android"
        val appLabel = entry.appLabel.ifBlank { entry.appPackage }

        val options = mutableListOf(
            StyledOptionItem("t5", "Temporary allow 5 min", description = "Unblock $domain for 5 minutes", topBadge = "TEMP"),
            StyledOptionItem("t15", "Temporary allow 15 min", description = "Unblock $domain for 15 minutes", topBadge = "TEMP"),
            StyledOptionItem("t60", "Temporary allow 60 min", description = "Unblock $domain for 1 hour", topBadge = "TEMP"),
            StyledOptionItem("wl_exact", "Allow exact", subtitle = domain, topBadge = "WHITELIST", topBadgeHighlight = true),
            StyledOptionItem("wl_sub", "Allow root + subdomains", subtitle = "*.$rootDomain", topBadge = "WILDCARD", topBadgeHighlight = true),
            StyledOptionItem("bl_exact", "Block exact", subtitle = domain, topBadge = "BLACKLIST"),
            StyledOptionItem("bl_sub", "Block root + subdomains", subtitle = "*.$rootDomain", topBadge = "WILDCARD"),
            StyledOptionItem("test", "Test rule", description = "Inspect matching list & latency", isActionRow = true, actionIconRes = R.drawable.ic_dns),
            StyledOptionItem("copy", "Copy domain", subtitle = domain, isActionRow = true, actionIconRes = R.drawable.ic_check),
            StyledOptionItem("rdap", "Live RDAP / ASN Lookup", description = "Check domain owner, registrar, ASN & country", isActionRow = true, actionIconRes = R.drawable.ic_dns),
            StyledOptionItem("pin", if (domain in app.configStore.current.watchlistDomains) "Unpin from Watchlist" else "Pin to Watchlist", description = "Highlight & alert whenever this domain connects", isActionRow = true, actionIconRes = R.drawable.ic_warning)
        )

        if (hasControllableApp) {
            options.add(StyledOptionItem("app_light", "Light filter app", subtitle = appLabel, description = "Ads only (HaGeZi Multi Light)", topBadge = "APP"))
            options.add(StyledOptionItem("app_bypass", "Bypass app", subtitle = appLabel, description = "Exclude app from VPN tunnel", topBadge = "APP"))
            options.add(StyledOptionItem("app_block", "Block all DNS for app", subtitle = appLabel, description = "DNS Kill-Switch for this app", topBadge = "KILL-SWITCH"))
        }

        StyledDialogHelper.showSingleChoice(
            context = requireContext(),
            theme = currentTheme,
            title = row.displayDomain,
            subtitle = "${entry.action.name} · ${entry.reason.name}",
            headerPill = if (row.isFirstSeen) "NEW DOMAIN" else entry.queryType,
            iconRes = R.drawable.ic_dns,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Close",
            onActionRowClick = { chosen ->
                when (chosen.id) {
                    "test" -> DomainTesterDialog.show(requireContext(), app, domain)
                    "copy" -> {
                        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("domain", domain))
                        Toast.makeText(requireContext(), "Copied: $domain", Toast.LENGTH_SHORT).show()
                    }
                    "rdap" -> runRdapAsnLookup(domain, rootDomain)
                    "pin" -> {
                        val added = app.configStore.toggleWatchlistDomain(domain)
                        Toast.makeText(requireContext(), if (added) "Pinned to Watchlist: $domain" else "Removed from Watchlist", Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onApply = { chosen ->
                when (chosen.id) {
                    "t5" -> {
                        app.domainEngine.addTemporaryAllow(domain, 5)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (5m): $domain", Toast.LENGTH_SHORT).show()
                    }
                    "t15" -> {
                        app.domainEngine.addTemporaryAllow(domain, 15)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (15m): $domain", Toast.LENGTH_SHORT).show()
                    }
                    "t60" -> {
                        app.domainEngine.addTemporaryAllow(domain, 60)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (60m): $domain", Toast.LENGTH_SHORT).show()
                    }
                    "wl_exact" -> {
                        app.configStore.addWhitelist(domain, includeSubdomains = false)
                        app.activityLog.reclassifyDomain(domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Whitelisted exact: $domain", Toast.LENGTH_SHORT).show()
                    }
                    "wl_sub" -> {
                        app.configStore.addWhitelist(rootDomain, includeSubdomains = true)
                        app.activityLog.reclassifyDomain(rootDomain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Whitelisted *.$rootDomain", Toast.LENGTH_SHORT).show()
                    }
                    "bl_exact" -> {
                        app.domainEngine.removeTemporaryAllow(domain, includeSubdomains = false)
                        app.configStore.addBlacklist(domain, includeSubdomains = false)
                        app.activityLog.reclassifyDomain(domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Blacklisted exact: $domain", Toast.LENGTH_SHORT).show()
                    }
                    "bl_sub" -> {
                        app.domainEngine.removeTemporaryAllow(rootDomain, includeSubdomains = true)
                        app.configStore.addBlacklist(rootDomain, includeSubdomains = true)
                        app.activityLog.reclassifyDomain(rootDomain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Blacklisted *.$rootDomain", Toast.LENGTH_SHORT).show()
                    }
                    "app_light" -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.LIGHT)
                        if (!app.domainEngine.hasLightDatabaseOnDisk()) {
                            app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
                        }
                        Toast.makeText(requireContext(), "$appLabel: Light ad filtering enabled", Toast.LENGTH_SHORT).show()
                    }
                    "app_bypass" -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.BYPASS)
                        NullShieldVpnService.reload(requireContext())
                        Toast.makeText(requireContext(), "$appLabel now bypasses filtering", Toast.LENGTH_SHORT).show()
                    }
                    "app_block" -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.BLOCK_ALL)
                        Toast.makeText(requireContext(), "$appLabel: DNS Kill-Switch enabled", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        )
    }

    private fun runRdapAsnLookup(domain: String, rootDomain: String) {
        val ctx = requireContext()
        Toast.makeText(ctx, "Looking up RDAP & ASN for $rootDomain…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val report = withContext(Dispatchers.IO) {
                val sb = StringBuilder()
                val ip = runCatching { InetAddress.getByName(domain).hostAddress }.getOrNull()
                if (!ip.isNullOrBlank()) {
                    sb.appendLine("Resolved IP: $ip")
                    val ipInfo = fetchJson("https://ipwho.is/$ip")
                    if (ipInfo != null) {
                        val conn = ipInfo.optJSONObject("connection")
                        val org = conn?.optString("org").orEmpty().ifBlank { conn?.optString("isp").orEmpty() }
                        val asn = conn?.optInt("asn", 0) ?: 0
                        val country = ipInfo.optString("country", "")
                        val city = ipInfo.optString("city", "")
                        if (asn > 0) sb.appendLine("ASN: AS$asn")
                        if (org.isNotBlank()) sb.appendLine("Network / Org: $org")
                        if (country.isNotBlank()) sb.appendLine("Location: $city, $country".trim(',', ' '))
                    }
                } else {
                    sb.appendLine("Resolved IP: (blocked or unreachable)")
                }
                val rdap = fetchJson("https://rdap.org/domain/$rootDomain")
                if (rdap != null) {
                    sb.appendLine()
                    sb.appendLine("RDAP ($rootDomain):")
                    val events = rdap.optJSONArray("events")
                    if (events != null) {
                        for (i in 0 until events.length()) {
                            val ev = events.optJSONObject(i) ?: continue
                            val act = ev.optString("eventAction", "")
                            val dt = ev.optString("eventDate", "").take(10)
                            if (act in setOf("registration", "expiration", "last changed") && dt.isNotBlank()) {
                                sb.appendLine("• ${act.replaceFirstChar { it.uppercase() }}: $dt")
                            }
                        }
                    }
                } else {
                    sb.appendLine("\nRDAP lookup unavailable for $rootDomain")
                }
                sb.toString().trim()
            }
            if (!isAdded) return@launch
            NullShieldDialogBuilder(requireContext()).setTitle("WHOIS / RDAP · $domain").setMessage(report).setPositiveButton("Close", null).show()
        }
    }

    private fun fetchJson(urlStr: String): JSONObject? {
        return try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 4000; readTimeout = 4000; instanceFollowRedirects = true
                setRequestProperty("Accept", "application/json"); setRequestProperty("User-Agent", "NullShield/3.5")
            }
            if (conn.responseCode in 200..299) JSONObject(conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }) else null
        } catch (_: Exception) { null }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class LogAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val iconResolver: (String) -> Drawable?,
        private val onQuickAction: (DisplayRow) -> Unit,
        private val onRowClick: (DisplayRow) -> Unit
    ) : ListAdapter<DisplayRow, LogAdapter.VH>(DIFF) {

        private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemLogEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        private fun formatStackedAge(tsMs: Long): Pair<String, Boolean> {
            val diffSec = ((System.currentTimeMillis() - tsMs) / 1000L).coerceAtLeast(0L)
            return when {
                diffSec < 60L -> "${diffSec}s\nnow" to true
                diffSec < 3600L -> "${diffSec / 60L}\nmin" to true
                diffSec < 86400L -> "${diffSec / 3600L}\nh" to false
                else -> "${diffSec / 86400L}\nd" to false
            }
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = getItem(position)
            val entry = row.entry
            val ctx = holder.binding.root.context
            val theme = themeProvider()
            val dp = ctx.resources.displayMetrics.density
            val lp = holder.binding.root.layoutParams as? ViewGroup.MarginLayoutParams

            if (theme.isEditorial) {
                holder.binding.root.background = ThemeStyler.editorialRowDividerDrawable(ctx, theme)
                holder.binding.root.setPadding((2 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt())
                if (lp != null && lp.bottomMargin != 0) {
                    lp.bottomMargin = 0
                    holder.binding.root.layoutParams = lp
                }
                val (ageLabel, isFresh) = formatStackedAge(entry.timestampMs)
                val isBlocked = entry.action == DnsAction.BLOCKED
                val timeCol = if (isBlocked && isFresh) theme.danger else theme.textSecondary
                val dotCol = if (isBlocked) theme.danger else theme.textTertiary
                holder.binding.tvLogTimeCol.visibility = View.VISIBLE
                holder.binding.tvLogTimeCol.text = ageLabel
                holder.binding.tvLogTimeCol.setTextColor(timeCol)
                holder.binding.timelineSpine.visibility = View.VISIBLE
                holder.binding.timelineSpine.configure(
                    spineColor = theme.outline,
                    dotColor = dotCol,
                    hideTop = (position == 0),
                    hideBottom = (position == itemCount - 1),
                    highlightRing = isBlocked && isFresh
                )
                holder.binding.viewStatusIndicator.visibility = View.GONE
            } else {
                holder.binding.root.background = ThemeStyler.cardDrawable(ctx, theme)
                holder.binding.root.setPadding((10 * dp).toInt(), (10 * dp).toInt(), (10 * dp).toInt(), (10 * dp).toInt())
                val wantMargin = (7 * dp).toInt()
                if (lp != null && lp.bottomMargin != wantMargin) {
                    lp.bottomMargin = wantMargin
                    holder.binding.root.layoutParams = lp
                }
                holder.binding.tvLogTimeCol.visibility = View.GONE
                holder.binding.timelineSpine.visibility = View.GONE
                holder.binding.viewStatusIndicator.visibility = View.VISIBLE
            }
            holder.binding.tvLogDomain.text = row.displayDomain
            holder.binding.tvLogDomain.setTextColor(
                if (entry.action == DnsAction.BLOCKED) theme.danger else theme.textPrimary
            )

            val ts = timeFmt.format(Date(entry.timestampMs))
            val appPart = if (entry.appLabel.isNotBlank()) " · ${entry.appLabel}" else ""
            val subPart = if (row.isRootGroup) " · ${row.subdomainCount} host${if (row.subdomainCount == 1) "" else "s"}" else ""
            val flagsPart = (if (entry.isWatchlisted) " · ★PIN" else "") + (if (entry.isScreenOff) " · SLEEP" else "")
            holder.binding.tvLogMeta.text = "$ts$appPart$subPart$flagsPart · ${entry.queryType} · ${entry.latencyMs}ms · ${entry.reason.name}"
            holder.binding.tvLogMeta.setTextColor(theme.textSecondary)

            if (row.isFirstSeen) {
                holder.binding.tvLogNewBadge.text = "NEW"
                holder.binding.tvLogNewBadge.visibility = View.VISIBLE
                val newBg = ColorUtils.blendARGB(theme.surface, theme.info, if (theme.isLight) 0.14f else 0.22f)
                holder.binding.tvLogNewBadge.background = ThemeStyler.pillDrawable(ctx, theme, newBg, theme.info)
                holder.binding.tvLogNewBadge.setTextColor(theme.info)
            } else if (entry.isFirstIn30d) {
                holder.binding.tvLogNewBadge.text = "30 d"
                holder.binding.tvLogNewBadge.visibility = View.VISIBLE
                val col30 = if (theme.isEditorial) theme.info else theme.accentSecondary
                val bg30 = ColorUtils.blendARGB(theme.surface, col30, if (theme.isLight) 0.12f else 0.18f)
                holder.binding.tvLogNewBadge.background = ThemeStyler.pillDrawable(ctx, theme, bg30, col30)
                holder.binding.tvLogNewBadge.setTextColor(col30)
            } else if (false) {
                holder.binding.tvLogNewBadge.visibility = View.VISIBLE
                val newBg = ColorUtils.blendARGB(theme.surface, theme.info, if (theme.isLight) 0.14f else 0.22f)
                holder.binding.tvLogNewBadge.background = ThemeStyler.pillDrawable(ctx, theme, newBg, theme.info)
                holder.binding.tvLogNewBadge.setTextColor(theme.info)
            } else {
                holder.binding.tvLogNewBadge.visibility = View.GONE
            }

            if (row.groupCount > 1) {
                holder.binding.tvLogGroupCount.text = "×${row.groupCount}"
                holder.binding.tvLogGroupCount.background = ThemeStyler.pillDrawable(ctx, theme)
                holder.binding.tvLogGroupCount.setTextColor(theme.textPrimary)
                holder.binding.tvLogGroupCount.visibility = View.VISIBLE
            } else {
                holder.binding.tvLogGroupCount.visibility = View.GONE
            }

            val icon = iconResolver(entry.appPackage)
            if (icon != null) {
                holder.binding.ivLogAppIcon.setImageDrawable(icon)
                holder.binding.ivLogAppIcon.visibility = View.VISIBLE
            } else {
                holder.binding.ivLogAppIcon.visibility = View.GONE
            }

            if (entry.action == DnsAction.BLOCKED) {
                holder.binding.viewStatusIndicator.setBackgroundColor(theme.danger)
                holder.binding.btnQuickAction.text = if (row.isRootGroup) "ALLOW *" else "ALLOW"
                if (theme.isEditorial) {
                    holder.binding.btnQuickAction.background = null
                    holder.binding.btnQuickAction.setTextColor(theme.accent)
                } else {
                    val allowBg = ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.14f else 0.20f)
                    holder.binding.btnQuickAction.background = ThemeStyler.pillDrawable(ctx, theme, allowBg, theme.accent)
                    holder.binding.btnQuickAction.setTextColor(theme.accent)
                }
            } else {
                holder.binding.viewStatusIndicator.setBackgroundColor(theme.accent)
                holder.binding.btnQuickAction.text = if (row.isRootGroup) "BLOCK *" else "BLOCK"
                if (theme.isEditorial) {
                    holder.binding.btnQuickAction.background = null
                    holder.binding.btnQuickAction.setTextColor(theme.textSecondary)
                } else {
                    val blockBg = ColorUtils.blendARGB(theme.surface, theme.danger, if (theme.isLight) 0.14f else 0.20f)
                    holder.binding.btnQuickAction.background = ThemeStyler.pillDrawable(ctx, theme, blockBg, theme.danger)
                    holder.binding.btnQuickAction.setTextColor(theme.danger)
                }
            }

            holder.binding.btnQuickAction.setOnClickListener { onQuickAction(row) }
            holder.binding.root.setOnClickListener { onRowClick(row) }
        }

        class VH(val binding: ItemLogEntryBinding) : RecyclerView.ViewHolder(binding.root)

        companion object {
            private val DIFF = object : DiffUtil.ItemCallback<DisplayRow>() {
                override fun areItemsTheSame(a: DisplayRow, b: DisplayRow): Boolean = a.key == b.key
                override fun areContentsTheSame(a: DisplayRow, b: DisplayRow): Boolean = a == b
            }
        }
    }
}
