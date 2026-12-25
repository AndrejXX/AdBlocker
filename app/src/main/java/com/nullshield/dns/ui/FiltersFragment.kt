package com.nullshield.dns.ui

import android.widget.TimePicker
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.FilterProfile
import com.nullshield.dns.data.PrivacyPacksCatalog
import com.nullshield.dns.data.QuickBlockCatalog
import com.nullshield.dns.data.SourceCategory
import com.nullshield.dns.databinding.DialogAddSourceBinding
import com.nullshield.dns.databinding.DialogScheduleBinding
import com.nullshield.dns.databinding.FragmentFiltersBinding
import com.nullshield.dns.databinding.ItemBlocklistSourceBinding
import com.nullshield.dns.databinding.ItemQuickBlockBinding
import com.nullshield.dns.sync.SyncScheduler
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import kotlinx.coroutines.launch
import java.text.NumberFormat
import java.util.Locale

class FiltersFragment : Fragment() {

    private enum class SourceFilter { ALL, ACTIVE, ADS, SECURITY, TELEMETRY, SPECIALTY, CUSTOM }

    private var _binding: FragmentFiltersBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private val numFmt = NumberFormat.getIntegerInstance(Locale.US)
    private var suppressUiListeners = false
    private var selectedSourceFilter = SourceFilter.ALL
    private var sourceSearchQuery = ""
    private var lastThemeId: String = ""

    private val localListLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val content = requireContext().contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            if (content.isNullOrBlank()) {
                Toast.makeText(requireContext(), "Selected file is empty", Toast.LENGTH_SHORT).show()
                return@registerForActivityResult
            }
            val fileName = uri.lastPathSegment?.substringAfterLast("/")?.substringBeforeLast(".") ?: "Local Blocklist"
            val added = app.listSyncManager.importLocalBlocklistFile(fileName, content)
            if (added != null) {
                Toast.makeText(requireContext(), "Imported '${added.name}' (${added.domainCount} rules) — compiling…", Toast.LENGTH_LONG).show()
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = true) }
            } else {
                Toast.makeText(requireContext(), "No valid domains found in file", Toast.LENGTH_LONG).show()
            }
        } catch (e: Exception) {
            Toast.makeText(requireContext(), "Local import failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentFiltersBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        if (arguments?.getBoolean(ARG_EMBEDDED, false) == true) {
            binding.headerFiltersStandalone.visibility = View.GONE
        }

        binding.btnRefreshFilters.setOnClickListener {
            val cur = app.configStore.current
            val t = AppThemeCatalog.resolveEffective(requireContext(), cur)
            renderQuickBlockServices(cur, t)
            renderPrivacyPacks(cur, t)
            renderSourcesList(cur, t)
            Toast.makeText(requireContext(), "Filters refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnRefreshQuickBlock.setOnClickListener {
            val cur = app.configStore.current
            renderQuickBlockServices(cur, AppThemeCatalog.resolveEffective(requireContext(), cur))
            Toast.makeText(requireContext(), "Quick Block list refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearQuickBlock.setOnClickListener {
            val count = app.configStore.current.quickBlockIds.size
            if (count == 0) {
                Toast.makeText(requireContext(), "All Quick Block services are already OFF", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear Quick Block Services?")
                .setMessage("Disable all $count active Quick Block service(s)?")
                .setPositiveButton("Clear") { _, _ ->
                    app.configStore.clearQuickBlocks()
                    Toast.makeText(requireContext(), "Quick Block services cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.btnRefreshPrivacyPacks.setOnClickListener {
            val cur = app.configStore.current
            renderPrivacyPacks(cur, AppThemeCatalog.resolveEffective(requireContext(), cur))
            Toast.makeText(requireContext(), "Privacy Packs refreshed", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearPrivacyPacks.setOnClickListener {
            val count = app.configStore.current.privacyPackIds.size
            if (count == 0) {
                Toast.makeText(requireContext(), "All Privacy Packs are already OFF", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            NullShieldDialogBuilder(requireContext())
                .setTitle("Clear Privacy Packs?")
                .setMessage("Disable all $count active Privacy Pack(s)?")
                .setPositiveButton("Clear") { _, _ ->
                    app.configStore.clearPrivacyPacks()
                    Toast.makeText(requireContext(), "Privacy Packs cleared", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.btnRefreshSources.setOnClickListener {
            val cur = app.configStore.current
            renderSourcesList(cur, AppThemeCatalog.resolveEffective(requireContext(), cur))
            app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
            Toast.makeText(requireContext(), "Refreshing filter sources…", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearSources.setOnClickListener {
            val cfg = app.configStore.current
            val customCount = cfg.sources.count { !it.isBuiltIn || it.category == SourceCategory.CUSTOM }
            val opts = mutableListOf(
                StyledOptionItem(
                    id = "reset_balanced",
                    title = "Reset to Balanced Default",
                    description = "Restores standard Balanced blocklists and syncs",
                    topBadge = "DEFAULT",
                    topBadgeHighlight = true
                )
            )
            if (customCount > 0) {
                opts.add(
                    StyledOptionItem(
                        id = "remove_custom",
                        title = "Remove Custom & Local Lists ($customCount)",
                        description = "Deletes all user-added URLs and imported local files",
                        topBadge = "CLEAR"
                    )
                )
            }
            StyledDialogHelper.showSingleChoice(
                context = requireContext(),
                theme = AppThemeCatalog.resolveEffective(requireContext(), cfg),
                title = "Clear / Reset Filter Sources",
                subtitle = "${cfg.sources.count { it.enabled }} ACTIVE · ${cfg.sources.size} TOTAL",
                iconRes = R.drawable.ic_delete,
                options = opts,
                selectedId = "",
                instantSelect = true,
                cancelButtonText = "Cancel",
                onApply = { chosen ->
                    when (chosen.id) {
                        "reset_balanced" -> {
                            app.configStore.applyProfile(FilterProfile.BALANCED)
                            app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
                            Toast.makeText(requireContext(), "Reset to Balanced profile", Toast.LENGTH_SHORT).show()
                        }
                        "remove_custom" -> {
                            val removed = app.configStore.removeAllCustomSources()
                            app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = true) }
                            Toast.makeText(requireContext(), "Removed $removed custom source(s)", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            )
        }

        binding.etSearchSources.doAfterTextChanged { txt ->
            sourceSearchQuery = txt?.toString()?.trim()?.lowercase(Locale.ROOT) ?: ""
            val cur = app.configStore.current
            renderSourcesList(cur, AppThemeCatalog.resolveEffective(requireContext(), cur))
        }

        binding.helpPrivacyPacks.setOnClickListener { HelpDialog.show(requireContext(), HelpDialog.PRIVACY_PACKS_TITLE, HelpDialog.PRIVACY_PACKS_MSG) }
        binding.btnListOptimizer.setOnClickListener { showDryRunSimulatorDialog() }
        binding.btnListOptimizer.setOnLongClickListener { showListOptimizerDialog(); true }
        binding.btnImportLocalList.setOnClickListener { localListLauncher.launch(arrayOf("text/plain", "*/*")) }

        binding.helpFilterProfile.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.FILTER_PROFILE_TITLE, HelpDialog.FILTER_PROFILE_MSG)
        }
        binding.helpSafeSearch.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.SAFESEARCH_TITLE, HelpDialog.SAFESEARCH_MSG)
        }
        binding.helpYoutubeRestricted.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.YOUTUBE_RESTRICTED_TITLE, HelpDialog.YOUTUBE_RESTRICTED_MSG)
        }
        binding.helpFocusSchedule.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.FOCUS_SCHEDULE_TITLE, HelpDialog.FOCUS_SCHEDULE_MSG)
        }
        binding.helpQuickBlock.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.QUICK_BLOCK_TITLE, HelpDialog.QUICK_BLOCK_MSG)
        }
        binding.helpSync.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.SYNC_TITLE, HelpDialog.SYNC_MSG)
        }
        binding.helpSourcesTools.setOnClickListener {
            HelpDialog.show(requireContext(), HelpDialog.OVERLAP_TITLE, HelpDialog.OVERLAP_MSG)
        }

        binding.chipGroupProfile.setOnCheckedStateChangeListener { _, checkedIds ->
            if (suppressUiListeners) return@setOnCheckedStateChangeListener
            val profile = when (checkedIds.firstOrNull()) {
                R.id.chipProfileLight -> FilterProfile.LIGHT
                R.id.chipProfileBalanced -> FilterProfile.BALANCED
                R.id.chipProfileStrict -> FilterProfile.STRICT
                else -> FilterProfile.CUSTOM
            }
            app.configStore.applyProfile(profile)
            if (profile != FilterProfile.CUSTOM) {
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
            }
        }

        binding.chipGroupSourceCategory.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedSourceFilter = when (checkedIds.firstOrNull()) {
                R.id.chipCatActive -> SourceFilter.ACTIVE
                R.id.chipCatAds -> SourceFilter.ADS
                R.id.chipCatSecurity -> SourceFilter.SECURITY
                R.id.chipCatTelemetry -> SourceFilter.TELEMETRY
                R.id.chipCatSpecialty -> SourceFilter.SPECIALTY
                R.id.chipCatCustom -> SourceFilter.CUSTOM
                else -> SourceFilter.ALL
            }
            val cfg = app.configStore.current
            renderSourcesList(cfg, AppThemeCatalog.resolveEffective(requireContext(), cfg))
        }

        binding.switchSafeSearch.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(safeSearchEnabled = isChecked) }
        }

        binding.switchYoutubeRestricted.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(youtubeRestrictedEnabled = isChecked) }
        }

        binding.rowFocusSchedule.setOnClickListener { showFocusScheduleDialog() }

        binding.btnSyncNow.setOnClickListener {
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = false)
            }
        }

        binding.switchWifiOnly.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(syncWifiOnly = isChecked) }
            val cur = app.configStore.current
            SyncScheduler.scheduleDaily(requireContext(), isChecked, cur.autoSyncListsEnabled)
            SyncScheduler.scheduleAppAutoUpdate(requireContext(), cur.autoUpdateAppEnabled, isChecked)
        }

        binding.btnHealthCheck.setOnClickListener { runSourcesHealthCheck() }
        binding.btnOverlapReport.setOnClickListener { showOverlapReportDialog() }
        binding.btnAddCustomSource.setOnClickListener { showAddSourceDialog() }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg -> renderConfig(cfg) }
                }
                launch {
                    app.listSyncManager.syncState.collect { sync ->
                        binding.btnSyncNow.isEnabled = !sync.isSyncing
                        binding.pbSyncing.visibility = if (sync.isSyncing) View.VISIBLE else View.GONE
                        binding.tvSyncDetail.text = when {
                            sync.isSyncing -> sync.progressText
                            sync.lastError != null -> sync.lastError
                            sync.lastResultMessage.isNotBlank() -> sync.lastResultMessage
                            else -> "Daily 24h sync · ETag & atomic rollback"
                        }
                    }
                }
            }
        }
    }

    private fun renderConfig(cfg: AppConfig) {
        suppressUiListeners = true
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)

        if (theme.id != lastThemeId) {
            lastThemeId = theme.id
            ThemeStyler.applyToHierarchy(binding.root, theme, applyRootBackground = true)
            ThemeStyler.attachSearchClearButton(binding.etSearchSources, theme)
        }

        val chipId = when (cfg.profile) {
            FilterProfile.LIGHT -> R.id.chipProfileLight
            FilterProfile.BALANCED -> R.id.chipProfileBalanced
            FilterProfile.STRICT -> R.id.chipProfileStrict
            FilterProfile.CUSTOM -> R.id.chipProfileCustom
        }
        if (binding.chipGroupProfile.checkedChipId != chipId) {
            binding.chipGroupProfile.check(chipId)
        }

        val activeCount = cfg.sources.count { it.enabled }
        binding.chipCatAll.text = "All (${cfg.sources.size})"
        binding.chipCatActive.text = "Active ($activeCount)"

        binding.switchSafeSearch.isChecked = cfg.safeSearchEnabled
        binding.switchYoutubeRestricted.isChecked = cfg.youtubeRestrictedEnabled

        val startStr = formatMinutes(cfg.scheduleStartMinutes)
        val endStr = formatMinutes(cfg.scheduleEndMinutes)
        binding.tvFocusScheduleSummary.text = if (cfg.scheduleEnabled) {
            val activeTag = if (app.domainEngine.isScheduleActiveNow()) " · ACTIVE NOW" else ""
            "$startStr–$endStr · ${cfg.scheduleServiceIds.size} service(s)$activeTag"
        } else {
            "Off · Auto-block services on schedule"
        }

        val ruleCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        binding.tvSyncSummary.text = "${numFmt.format(ruleCount)} compiled domains"
        binding.switchWifiOnly.isChecked = cfg.syncWifiOnly

        renderQuickBlockServices(cfg, theme)
        renderPrivacyPacks(cfg, theme)
                        renderSourcesList(cfg, theme)
        suppressUiListeners = false
    }

    private fun showFocusScheduleDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val dlg = DialogScheduleBinding.inflate(layoutInflater)

        var startMin = cfg.scheduleStartMinutes
        var endMin = cfg.scheduleEndMinutes
        val selectedIds = cfg.scheduleServiceIds.toMutableSet()

        dlg.switchScheduleEnabled.isChecked = cfg.scheduleEnabled
        ThemeStyler.styleSwitch(dlg.switchScheduleEnabled, theme)
        dlg.btnScheduleStart.text = formatMinutes(startMin)
        dlg.btnScheduleEnd.text = formatMinutes(endMin)

        fun showZoomableTimePicker(title: String, initialMin: Int, onPicked: (Int) -> Unit) {
            val picker = TimePicker(ctx).apply {
                setIs24HourView(true)
                hour = initialMin / 60
                minute = initialMin % 60
            }
            NullShieldDialogBuilder(ctx)
                .setTitle(title)
                .setBadge("TIME")
                .setView(picker)
                .setPositiveButton("OK") { _, _ ->
                    onPicked(picker.hour * 60 + picker.minute)
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        dlg.btnScheduleStart.setOnClickListener {
            showZoomableTimePicker("Start Time", startMin) { picked ->
                startMin = picked
                dlg.btnScheduleStart.text = formatMinutes(startMin)
            }
        }

        dlg.btnScheduleEnd.setOnClickListener {
            showZoomableTimePicker("End Time", endMin) { picked ->
                endMin = picked
                dlg.btnScheduleEnd.text = formatMinutes(endMin)
            }
        }

        dlg.containerScheduleServices.removeAllViews()
        for (svc in QuickBlockCatalog.ALL) {
            val cb = CheckBox(ctx).apply {
                text = svc.name
                isChecked = svc.id in selectedIds
                setOnCheckedChangeListener { _, isChecked ->
                    if (isChecked) selectedIds.add(svc.id) else selectedIds.remove(svc.id)
                }
            }
            dlg.containerScheduleServices.addView(cb)
        }

        NullShieldDialogBuilder(ctx)
            .setTitle("Focus Schedule")
            .setView(dlg.root)
            .setPositiveButton("Save") { _, _ ->
                app.configStore.update {
                    it.copy(
                        scheduleEnabled = dlg.switchScheduleEnabled.isChecked,
                        scheduleStartMinutes = startMin,
                        scheduleEndMinutes = endMin,
                        scheduleServiceIds = selectedIds.toSet()
                    )
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun runSourcesHealthCheck() {
        val ctx = requireContext()
        Toast.makeText(ctx, "Testing active blocklist URLs…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            val results = app.listSyncManager.checkSourcesHealth()
            if (!isAdded) return@launch
            val msg = if (results.isEmpty()) {
                "No blocklist sources are enabled."
            } else {
                buildString {
                    for (r in results) {
                        val icon = if (r.ok) "[OK]" else "[DEAD]"
                        appendLine("$icon ${r.sourceName}")
                        appendLine("   ${r.detail}")
                    }
                }.trim()
            }
            NullShieldDialogBuilder(requireContext())
                .setTitle("Blocklist URL Health Check")
                .setMessage(msg)
                .setPositiveButton("Close", null)
                .show()
        }
    }

    private fun renderQuickBlockServices(cfg: AppConfig, theme: AppThemeSpec) {
        binding.containerQuickBlock.removeAllViews()
        val inflater = LayoutInflater.from(requireContext())
        for (svc in QuickBlockCatalog.ALL) {
            val row = ItemQuickBlockBinding.inflate(inflater, binding.containerQuickBlock, false)
            row.tvQuickBlockName.text = svc.name
            row.tvQuickBlockName.setTextColor(theme.textPrimary)
            row.tvQuickBlockSub.text = "${svc.subtitle} (${svc.domains.size} domains)"
            row.tvQuickBlockSub.setTextColor(theme.textSecondary)
            ThemeStyler.styleSwitch(row.switchQuickBlock, theme)
            row.switchQuickBlock.setOnCheckedChangeListener(null)
            row.switchQuickBlock.isChecked = svc.id in cfg.quickBlockIds
            row.switchQuickBlock.setOnCheckedChangeListener { _, isChecked ->
                app.configStore.setQuickBlockEnabled(svc.id, isChecked)
            }
            binding.containerQuickBlock.addView(row.root)
        }
    }

    private fun renderSourcesList(cfg: AppConfig, theme: AppThemeSpec) {
        val ctx = requireContext()
        binding.containerSources.removeAllViews()

        val filtered = cfg.sources.filter { src ->
            val catOk = when (selectedSourceFilter) {
                SourceFilter.ALL -> true
                SourceFilter.ACTIVE -> src.enabled
                SourceFilter.ADS -> src.category == SourceCategory.ADS
                SourceFilter.SECURITY -> src.category == SourceCategory.SECURITY
                SourceFilter.TELEMETRY -> src.category == SourceCategory.TELEMETRY
                SourceFilter.SPECIALTY -> src.category == SourceCategory.SPECIALTY
                SourceFilter.CUSTOM -> !src.isBuiltIn || src.category == SourceCategory.CUSTOM
            }
            val queryOk = sourceSearchQuery.isEmpty() ||
                src.name.contains(sourceSearchQuery, true) ||
                src.url.contains(sourceSearchQuery, true) ||
                src.description.contains(sourceSearchQuery, true)
            catOk && queryOk
        }

        if (filtered.isEmpty()) {
            val emptyTv = TextView(ctx).apply {
                text = when (selectedSourceFilter) {
                    SourceFilter.ACTIVE -> "No active blocklists. Enable at least one list and tap Sync Now."
                    SourceFilter.CUSTOM -> "No custom URLs added yet. Tap 'Add URL' above to add your own list."
                    else -> "No filter lists in this category."
                }
                setTextColor(theme.textTertiary)
                textSize = 12f
                val p = (16 * resources.displayMetrics.density).toInt()
                setPadding(p, p, p, p)
            }
            binding.containerSources.addView(emptyTv)
            return
        }

        val inflater = LayoutInflater.from(ctx)
        for (source in filtered) {
            val itemBinding = ItemBlocklistSourceBinding.inflate(inflater, binding.containerSources, false)
            itemBinding.root.background = if (theme.isEditorial) ThemeStyler.editorialRowDividerDrawable(ctx, theme) else ThemeStyler.cardDrawable(ctx, theme)
            itemBinding.tvSourceName.text = source.name
            itemBinding.tvSourceName.setTextColor(theme.textPrimary)
            itemBinding.tvSourceCategory.text = source.category.badge
            itemBinding.tvSourceCategory.background = ThemeStyler.pillDrawable(ctx, theme)
            val catColor = when (source.category) {
                SourceCategory.ADS -> theme.info
                SourceCategory.SECURITY -> theme.danger
                SourceCategory.TELEMETRY -> theme.warning
                SourceCategory.SPECIALTY -> if (theme.isEditorial) theme.info else theme.accentSecondary
                SourceCategory.CUSTOM -> theme.accent
            }
            itemBinding.tvSourceCategory.setTextColor(catColor)

            if (source.description.isNotBlank()) {
                itemBinding.tvSourceDesc.text = source.description
                itemBinding.tvSourceDesc.setTextColor(theme.textSecondary)
                itemBinding.tvSourceDesc.visibility = View.VISIBLE
            } else {
                itemBinding.tvSourceDesc.visibility = View.GONE
            }

            val countStr = if (source.domainCount > 0) "${numFmt.format(source.domainCount)} domains" else "Not synced"
            val overlapStr = if (source.enabled && source.domainCount > 0 && (source.uniqueAddedCount > 0 || source.duplicateCount > 0)) {
                val pct = ((source.duplicateCount * 100.0) / source.domainCount).toInt().coerceIn(0, 100)
                " · +${numFmt.format(source.uniqueAddedCount)} unique (${pct}% overlap)"
            } else {
                ""
            }
            val hits = app.domainEngine.getSourceHitCount(source.id)
            val hitsStr = if (hits > 0L) " · ${numFmt.format(hits)} hits" else ""
            itemBinding.tvSourceMeta.text = if (source.lastError != null) {
                "Error: ${source.lastError} · $countStr"
            } else {
                "$countStr$overlapStr$hitsStr"
            }
            itemBinding.tvSourceMeta.setTextColor(theme.textTertiary)

            ThemeStyler.styleSwitch(itemBinding.switchSourceEnabled, theme)
            itemBinding.switchSourceEnabled.setOnCheckedChangeListener(null)
            itemBinding.switchSourceEnabled.isChecked = source.enabled
            itemBinding.switchSourceEnabled.setOnCheckedChangeListener { _, isChecked ->
                app.configStore.setSourceEnabled(source.id, isChecked)
            }

            if (!source.isBuiltIn) {
                itemBinding.btnDeleteSource.visibility = View.VISIBLE
                itemBinding.btnDeleteSource.setColorFilter(theme.textSecondary)
                itemBinding.btnDeleteSource.setOnClickListener {
                    app.configStore.removeCustomSource(source.id)
                }
            } else {
                itemBinding.btnDeleteSource.visibility = View.GONE
            }

            binding.containerSources.addView(itemBinding.root)
        }
    }

    private fun showOverlapReportDialog() {
        val enabled = app.configStore.current.sources.filter { it.enabled }
        val msg = if (enabled.isEmpty()) {
            "No blocklists are currently enabled."
        } else {
            val totalRaw = enabled.sumOf { it.domainCount }
            val totalUnique = enabled.sumOf { it.uniqueAddedCount }
            val totalDups = enabled.sumOf { it.duplicateCount }
            if (totalUnique == 0 && totalDups == 0) {
                "Overlap statistics are computed during compilation. Tap 'Recompile Now' to calculate exact duplicate percentages per list."
            } else {
                buildString {
                    appendLine("Total parsed: ${numFmt.format(totalRaw)}")
                    appendLine("Unique compiled: ${numFmt.format(totalUnique)}")
                    appendLine("Duplicates removed: ${numFmt.format(totalDups)}")
                    appendLine()
                    for (src in enabled) {
                        val pct = if (src.domainCount > 0) ((src.duplicateCount * 100.0) / src.domainCount).toInt() else 0
                        appendLine("• ${src.name}")
                        appendLine("  Parsed: ${numFmt.format(src.domainCount)} | Unique added: +${numFmt.format(src.uniqueAddedCount)} | Overlap: $pct%")
                    }
                }.trim()
            }
        }

        NullShieldDialogBuilder(requireContext())
            .setTitle("Blocklist Overlap Analysis")
            .setMessage(msg)
            .setPositiveButton("Close", null)
            .setNeutralButton("Recompile Now") { _, _ ->
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = true) }
            }
            .show()
    }

    private fun showAddSourceDialog() {
        val dlgBinding = DialogAddSourceBinding.inflate(layoutInflater)
        NullShieldDialogBuilder(requireContext())
            .setTitle("Add Custom Blocklist URL")
            .setView(dlgBinding.root)
            .setPositiveButton("Add") { _, _ ->
                val name = dlgBinding.etSourceName.text?.toString() ?: ""
                val url = dlgBinding.etSourceUrl.text?.toString() ?: ""
                if (app.configStore.addCustomSource(name, url)) {
                    Toast.makeText(requireContext(), "Custom list added — tap Sync Now", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(requireContext(), "URL must start with https:// or http://", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun renderPrivacyPacks(cfg: AppConfig, theme: AppThemeSpec) {
        val ctx = requireContext()
        binding.containerPrivacyPacks.removeAllViews()
        val inflater = LayoutInflater.from(ctx)
        for (pack in PrivacyPacksCatalog.ALL) {
            val row = ItemQuickBlockBinding.inflate(inflater, binding.containerPrivacyPacks, false)
            row.tvQuickBlockName.text = "${pack.name} (${pack.domains.size})"
            row.tvQuickBlockName.setTextColor(theme.textPrimary)
            ThemeStyler.styleSwitch(row.switchQuickBlock, theme)
            row.switchQuickBlock.setOnCheckedChangeListener(null)
            row.switchQuickBlock.isChecked = pack.id in cfg.privacyPackIds
            row.switchQuickBlock.setOnCheckedChangeListener { _, isChecked ->
                app.configStore.setPrivacyPackEnabled(pack.id, isChecked)
            }
            row.root.setOnClickListener { Toast.makeText(ctx, pack.description, Toast.LENGTH_SHORT).show() }
            binding.containerPrivacyPacks.addView(row.root)
        }
    }

    private fun showDryRunSimulatorDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val options = listOf(
            FilterProfile.LIGHT, FilterProfile.BALANCED, FilterProfile.STRICT
        ).map { prof ->
            val targetIds = when (prof) {
                FilterProfile.LIGHT -> com.nullshield.dns.data.DefaultSources.LIGHT_IDS
                FilterProfile.BALANCED -> com.nullshield.dns.data.DefaultSources.BALANCED_IDS
                FilterProfile.STRICT -> com.nullshield.dns.data.DefaultSources.STRICT_IDS
                FilterProfile.CUSTOM -> emptySet()
            }
            val estRules = cfg.sources.filter { it.isBuiltIn && it.id in targetIds }.sumOf { it.domainCount }
            val delta = estRules - cfg.compiledRuleCount
            val sign = if (delta >= 0) "+" else ""
            StyledOptionItem(
                id = prof.name,
                title = "${prof.name} (~${numFmt.format(estRules)} rules)",
                subtitle = "Delta vs active: $sign${numFmt.format(delta)} rules",
                description = "${targetIds.size} built-in lists · Tap to apply profile",
                topBadge = if (prof == cfg.profile) "ACTIVE" else "SIMULATE",
                topBadgeHighlight = prof == cfg.profile
            )
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx, theme = AppThemeCatalog.resolveEffective(requireContext(), cfg),
            title = "Dry-Run Profile Simulator", subtitle = "PREVIEW IMPACT BEFORE SWITCHING",
            iconRes = R.drawable.ic_shield_filled, options = options, selectedId = cfg.profile.name,
            instantSelect = true, cancelButtonText = "Close",
            onApply = { chosen ->
                val target = runCatching { FilterProfile.valueOf(chosen.id) }.getOrNull() ?: return@showSingleChoice
                app.configStore.applyProfile(target)
                app.appScope.launch { app.listSyncManager.syncAll(forceRecompile = false) }
            }
        )
    }

    private fun showListOptimizerDialog() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val theme = AppThemeCatalog.resolveEffective(requireContext(), cfg)
        val redundant = cfg.sources.filter { s ->
            s.enabled && s.domainCount > 0 && ((s.duplicateCount * 100.0) / s.domainCount) >= 80.0
        }
        if (redundant.isEmpty()) {
            NullShieldDialogBuilder(ctx)
                .setTitle("List Optimizer")
                .setMessage("Your active blocklists are well balanced — no enabled list has >80% overlap with other lists.")
                .setPositiveButton("Great", null)
                .show()
            return
        }
        val options = redundant.map { s ->
            val pct = ((s.duplicateCount * 100.0) / s.domainCount).toInt().coerceIn(0, 100)
            StyledOptionItem(
                id = s.id,
                title = s.name,
                subtitle = "$pct% overlap · only +${numFmt.format(s.uniqueAddedCount)} unique",
                description = "Tap to disable this redundant list and save RAM",
                topBadge = "REDUNDANT",
                topBadgeHighlight = true
            )
        }
        StyledDialogHelper.showSingleChoice(
            context = ctx,
            theme = theme,
            title = "List Optimizer",
            subtitle = "LISTS WITH >80% OVERLAP",
            headerPill = "${redundant.size} FOUND",
            iconRes = R.drawable.ic_shield_filled,
            options = options,
            selectedId = "",
            instantSelect = true,
            cancelButtonText = "Close",
            onApply = { chosen ->
                app.configStore.setSourceEnabled(chosen.id, false)
                Toast.makeText(ctx, "Disabled ${chosen.title} — tap Sync Now to recompile", Toast.LENGTH_SHORT).show()
            }
        )
    }

    private fun formatMinutes(totalMin: Int): String {
        val safe = totalMin.coerceIn(0, 1439)
        return String.format(Locale.US, "%02d:%02d", safe / 60, safe % 60)
    }

    override fun onDestroyView() {
        lastThemeId = ""
        super.onDestroyView()
        _binding = null
    }

    companion object {
        private const val ARG_EMBEDDED = "embedded"
        fun newEmbedded(): FiltersFragment = FiltersFragment().apply {
            arguments = Bundle().apply { putBoolean(ARG_EMBEDDED, true) }
        }
    }
}
