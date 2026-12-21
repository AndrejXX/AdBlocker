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
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.databinding.FragmentLogsBinding
import com.nullshield.dns.databinding.ItemLogEntryBinding
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class LogsFragment : Fragment() {

    private enum class LogFilter { ALL, BLOCKED, ALLOWED }

    private data class DisplayRow(
        val key: String,
        val entry: DnsLogEntry,
        val groupCount: Int,
        val isGrouped: Boolean,
        val themeId: String
    )

    private var _binding: FragmentLogsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentFilter = LogFilter.ALL
    private var pendingExternalFilter: LogFilter? = null
    private var groupedMode = false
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

        currentTheme = AppThemeCatalog.byId(app.configStore.current.themeId)

        adapter = LogAdapter(
            themeProvider = { currentTheme },
            iconResolver = { pkg -> resolveIcon(pkg) },
            onQuickAction = { entry ->
                if (entry.action == DnsAction.BLOCKED) {
                    app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                    app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = false)
                    Toast.makeText(requireContext(), "Allowed: ${entry.domain}", Toast.LENGTH_SHORT).show()
                } else {
                    app.domainEngine.removeTemporaryAllow(entry.domain, includeSubdomains = false)
                    app.configStore.addBlacklist(entry.domain, includeSubdomains = false)
                    app.activityLog.reclassifyDomain(entry.domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = false)
                    Toast.makeText(requireContext(), "Blocked: ${entry.domain}", Toast.LENGTH_SHORT).show()
                }
            },
            onRowClick = { entry -> showDomainOptionsDialog(entry) }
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
                else -> LogFilter.ALL
            }
            applyFilter()
        }

        binding.btnToggleGrouped.setOnClickListener {
            groupedMode = !groupedMode
            binding.btnToggleGrouped.text = if (groupedMode) "GROUPED" else "LIVE"
            binding.btnToggleGrouped.setTextColor(if (groupedMode) currentTheme.accent else currentTheme.textPrimary)
            applyFilter()
        }

        binding.btnExportLogs.setOnClickListener {
            if (lastFilteredRaw.isEmpty()) {
                Toast.makeText(requireContext(), "No log entries to export", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val options = arrayOf("Export as CSV (spreadsheet)", "Export as TXT (plain log)")
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("Export Filtered DNS Logs")
                .setItems(options) { _, which ->
                    exportAsCsv = (which == 0)
                    val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
                    val ext = if (exportAsCsv) "csv" else "txt"
                    exportLogsLauncher.launch("nullshield-logs-$stamp.$ext")
                }
                .show()
        }

        binding.btnFilterApp.setOnClickListener { showAppFilterDialog() }

        binding.btnClearLog.setOnClickListener {
            app.activityLog.clearLog()
        }

        applyTheme(currentTheme)

        pendingExternalFilter?.let { ext ->
            pendingExternalFilter = null
            applyExternalFilter(ext == LogFilter.BLOCKED)
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        val nextTheme = AppThemeCatalog.byId(cfg.themeId)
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
                        binding.tvLogCount.text = "${entries.size} / 500"
                        applyFilter()
                    }
                }
            }
        }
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
        binding.btnToggleGrouped.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnToggleGrouped.setTextColor(if (groupedMode) theme.accent else theme.textPrimary)
        binding.btnExportLogs.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnExportLogs.setTextColor(theme.info)
        binding.btnFilterApp.background = ThemeStyler.pillDrawable(requireContext(), theme)
        binding.btnFilterApp.setTextColor(theme.info)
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
        val labels = ArrayList<String>(sortedApps.size + 1).apply {
            add("All Apps")
            sortedApps.forEach { add(it.value) }
        }
        val currentIdx = if (selectedAppPkg.isBlank()) {
            0
        } else {
            val idx = sortedApps.indexOfFirst { it.key == selectedAppPkg }
            if (idx >= 0) idx + 1 else 0
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Filter Logs by App")
            .setSingleChoiceItems(labels.toTypedArray(), currentIdx) { dialog, which ->
                dialog.dismiss()
                if (which == 0) {
                    selectedAppPkg = ""
                    binding.btnFilterApp.text = "APP: ALL"
                } else {
                    val chosen = sortedApps[which - 1]
                    selectedAppPkg = chosen.key
                    binding.btnFilterApp.text = chosen.value
                }
                applyFilter()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun applyFilter() {
        val filtered = allEntries.filter { entry ->
            val matchesTab = when (currentFilter) {
                LogFilter.ALL -> true
                LogFilter.BLOCKED -> entry.action == DnsAction.BLOCKED
                LogFilter.ALLOWED -> entry.action == DnsAction.ALLOWED
            }
            val matchesApp = selectedAppPkg.isBlank() || entry.appPackage == selectedAppPkg
            val matchesQuery = searchQuery.isEmpty() ||
                entry.domain.contains(searchQuery) ||
                entry.appLabel.lowercase(Locale.ROOT).contains(searchQuery) ||
                entry.appPackage.lowercase(Locale.ROOT).contains(searchQuery)
            matchesTab && matchesApp && matchesQuery
        }
        lastFilteredRaw = filtered
        val tid = currentTheme.id

        val rows: List<DisplayRow> = if (!groupedMode) {
            filtered.map { DisplayRow(key = "live:${it.id}", entry = it, groupCount = 1, isGrouped = false, themeId = tid) }
        } else {
            val map = LinkedHashMap<String, Pair<DnsLogEntry, Int>>()
            for (e in filtered) {
                val key = "${e.domain}|${e.action.name}"
                val prev = map[key]
                if (prev == null) {
                    map[key] = Pair(e, 1)
                } else {
                    map[key] = Pair(prev.first, prev.second + 1)
                }
            }
            map.entries
                .sortedByDescending { it.value.second }
                .map { DisplayRow(key = "grp:${it.key}", entry = it.value.first, groupCount = it.value.second, isGrouped = true, themeId = tid) }
        }

        adapter.submitList(rows)
        binding.tvEmptyActivity.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun buildExportPayload(entries: List<DnsLogEntry>, asCsv: Boolean): String {
        val tsFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            if (asCsv) {
                appendLine("timestamp,domain,type,action,reason,latency_ms,app_label,app_package")
                for (e in entries) {
                    val ts = tsFmt.format(Date(e.timestampMs))
                    val safeApp = e.appLabel.replace(",", " ")
                    appendLine("$ts,${e.domain},${e.queryType},${e.action.name},${e.reason.name},${e.latencyMs},$safeApp,${e.appPackage}")
                }
            } else {
                appendLine("# NullShield DNS Activity Log Export")
                for (e in entries) {
                    val ts = tsFmt.format(Date(e.timestampMs))
                    val appPart = if (e.appLabel.isNotBlank()) " [${e.appLabel}]" else ""
                    appendLine("$ts  ${e.action.name}  ${e.queryType}  ${e.domain}$appPart  (${e.reason.name}, ${e.latencyMs}ms)")
                }
            }
        }
    }

    private fun showDomainOptionsDialog(entry: DnsLogEntry) {
        val items = mutableListOf(
            "Temporary allow 5 min",
            "Temporary allow 15 min",
            "Temporary allow 60 min",
            "Allow exact (${entry.domain})",
            "Allow domain + subdomains (*.${entry.domain})",
            "Block exact (${entry.domain})",
            "Block domain + subdomains (*.${entry.domain})",
            "Test rule for ${entry.domain}",
            "Copy domain"
        )
        val hasControllableApp = entry.appPackage.isNotBlank() && entry.appPackage != "android"
        if (hasControllableApp) {
            val label = entry.appLabel.ifBlank { entry.appPackage }
            items.add("Light filter app ($label)")
            items.add("Bypass app ($label)")
            items.add("Block all DNS for app ($label)")
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle(entry.domain)
            .setItems(items.toTypedArray()) { _, which ->
                when (which) {
                    0 -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 5)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (5m): ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    1 -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 15)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (15m): ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    2 -> {
                        app.domainEngine.addTemporaryAllow(entry.domain, 60)
                        app.dnsCache.clear()
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.TEMP_ALLOW, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Temporarily allowed (60m): ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    3 -> {
                        app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Whitelisted exact: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    4 -> {
                        app.configStore.addWhitelist(entry.domain, includeSubdomains = true)
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Whitelisted *.${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    5 -> {
                        app.domainEngine.removeTemporaryAllow(entry.domain, includeSubdomains = false)
                        app.configStore.addBlacklist(entry.domain, includeSubdomains = false)
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Blacklisted exact: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    6 -> {
                        app.domainEngine.removeTemporaryAllow(entry.domain, includeSubdomains = true)
                        app.configStore.addBlacklist(entry.domain, includeSubdomains = true)
                        app.activityLog.reclassifyDomain(entry.domain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Blacklisted *.${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    7 -> DomainTesterDialog.show(requireContext(), app, entry.domain)
                    8 -> {
                        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("domain", entry.domain))
                        Toast.makeText(requireContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show()
                    }
                    9 -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.LIGHT)
                        if (!app.domainEngine.hasLightDatabaseOnDisk()) {
                            app.appScope.launch { app.listSyncManager.syncLightDatabase(forceDownload = true) }
                        }
                        Toast.makeText(
                            requireContext(),
                            "${entry.appLabel.ifBlank { entry.appPackage }}: Light ad filtering enabled",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                    10 -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.BYPASS)
                        NullShieldVpnService.reload(requireContext())
                        Toast.makeText(
                            requireContext(),
                            "${entry.appLabel.ifBlank { entry.appPackage }} now bypasses filtering",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                    11 -> if (hasControllableApp) {
                        app.configStore.setAppPolicy(entry.appPackage, AppDnsPolicy.BLOCK_ALL)
                        Toast.makeText(
                            requireContext(),
                            "${entry.appLabel.ifBlank { entry.appPackage }}: DNS Kill-Switch enabled",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            }
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class LogAdapter(
        private val themeProvider: () -> AppThemeSpec,
        private val iconResolver: (String) -> Drawable?,
        private val onQuickAction: (DnsLogEntry) -> Unit,
        private val onRowClick: (DnsLogEntry) -> Unit
    ) : ListAdapter<DisplayRow, LogAdapter.VH>(DIFF) {

        private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemLogEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = getItem(position)
            val entry = row.entry
            val ctx = holder.binding.root.context
            val theme = themeProvider()

            holder.binding.root.background = ThemeStyler.cardDrawable(ctx, theme)
            holder.binding.tvLogDomain.text = entry.domain
            holder.binding.tvLogDomain.setTextColor(theme.textPrimary)

            val ts = timeFmt.format(Date(entry.timestampMs))
            val appPart = if (entry.appLabel.isNotBlank()) " · ${entry.appLabel}" else ""
            holder.binding.tvLogMeta.text = "$ts$appPart · ${entry.queryType} · ${entry.latencyMs}ms · ${entry.reason.name}"
            holder.binding.tvLogMeta.setTextColor(theme.textSecondary)

            if (row.isGrouped && row.groupCount > 1) {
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
                holder.binding.btnQuickAction.text = "ALLOW"
                val allowBg = ColorUtils.blendARGB(theme.surface, theme.accent, if (theme.isLight) 0.14f else 0.20f)
                holder.binding.btnQuickAction.background = ThemeStyler.pillDrawable(ctx, theme, allowBg, theme.accent)
                holder.binding.btnQuickAction.setTextColor(theme.accent)
            } else {
                holder.binding.viewStatusIndicator.setBackgroundColor(theme.accent)
                holder.binding.btnQuickAction.text = "BLOCK"
                val blockBg = ColorUtils.blendARGB(theme.surface, theme.danger, if (theme.isLight) 0.14f else 0.20f)
                holder.binding.btnQuickAction.background = ThemeStyler.pillDrawable(ctx, theme, blockBg, theme.danger)
                holder.binding.btnQuickAction.setTextColor(theme.danger)
            }

            holder.binding.btnQuickAction.setOnClickListener { onQuickAction(entry) }
            holder.binding.root.setOnClickListener { onRowClick(entry) }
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
