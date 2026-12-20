package com.nullshield.dns.ui

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.FilterProfile
import com.nullshield.dns.data.QuickBlockCatalog
import com.nullshield.dns.databinding.DialogAddSourceBinding
import com.nullshield.dns.databinding.FragmentFiltersBinding
import com.nullshield.dns.databinding.ItemBlocklistSourceBinding
import com.nullshield.dns.databinding.ItemQuickBlockBinding
import com.nullshield.dns.sync.SyncScheduler
import kotlinx.coroutines.launch
import java.text.NumberFormat
import java.util.Locale

class FiltersFragment : Fragment() {

    private var _binding: FragmentFiltersBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private val numFmt = NumberFormat.getIntegerInstance(Locale.US)
    private var suppressUiListeners = false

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

        binding.btnSyncNow.setOnClickListener {
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = false)
            }
        }

        binding.switchWifiOnly.setOnCheckedChangeListener { _, isChecked ->
            if (suppressUiListeners) return@setOnCheckedChangeListener
            app.configStore.update { it.copy(syncWifiOnly = isChecked) }
            SyncScheduler.scheduleDaily(requireContext(), isChecked)
        }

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

        val chipId = when (cfg.profile) {
            FilterProfile.LIGHT -> R.id.chipProfileLight
            FilterProfile.BALANCED -> R.id.chipProfileBalanced
            FilterProfile.STRICT -> R.id.chipProfileStrict
            FilterProfile.CUSTOM -> R.id.chipProfileCustom
        }
        if (binding.chipGroupProfile.checkedChipId != chipId) {
            binding.chipGroupProfile.check(chipId)
        }

        binding.btnSyncNow.backgroundTintList = ColorStateList.valueOf(cfg.accentColor.primaryHex)

        val ruleCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        binding.tvSyncSummary.text = "${numFmt.format(ruleCount)} compiled domains"
        binding.switchWifiOnly.isChecked = cfg.syncWifiOnly

        renderQuickBlockServices(cfg)
        renderSourcesList(cfg)
        suppressUiListeners = false
    }

    private fun renderQuickBlockServices(cfg: AppConfig) {
        binding.containerQuickBlock.removeAllViews()
        val inflater = LayoutInflater.from(requireContext())
        for (svc in QuickBlockCatalog.ALL) {
            val row = ItemQuickBlockBinding.inflate(inflater, binding.containerQuickBlock, false)
            row.tvQuickBlockName.text = svc.name
            row.tvQuickBlockSub.text = "${svc.subtitle} (${svc.domains.size} domains)"
            row.switchQuickBlock.setOnCheckedChangeListener(null)
            row.switchQuickBlock.isChecked = svc.id in cfg.quickBlockIds
            row.switchQuickBlock.setOnCheckedChangeListener { _, isChecked ->
                app.configStore.setQuickBlockEnabled(svc.id, isChecked)
            }
            binding.containerQuickBlock.addView(row.root)
        }
    }

    private fun renderSourcesList(cfg: AppConfig) {
        binding.containerSources.removeAllViews()
        val inflater = LayoutInflater.from(requireContext())
        for (source in cfg.sources) {
            val itemBinding = ItemBlocklistSourceBinding.inflate(inflater, binding.containerSources, false)
            itemBinding.tvSourceName.text = source.name
            val countStr = if (source.domainCount > 0) "${numFmt.format(source.domainCount)} domains" else "Not synced"
            val overlapStr = if (source.enabled && source.domainCount > 0 && (source.uniqueAddedCount > 0 || source.duplicateCount > 0)) {
                val pct = ((source.duplicateCount * 100.0) / source.domainCount).toInt().coerceIn(0, 100)
                " · +${numFmt.format(source.uniqueAddedCount)} unique (${pct}% overlap)"
            } else {
                ""
            }
            itemBinding.tvSourceMeta.text = if (source.lastError != null) {
                "Error: ${source.lastError} · $countStr"
            } else {
                "$countStr$overlapStr"
            }

            itemBinding.switchSourceEnabled.setOnCheckedChangeListener(null)
            itemBinding.switchSourceEnabled.isChecked = source.enabled
            itemBinding.switchSourceEnabled.setOnCheckedChangeListener { _, isChecked ->
                app.configStore.setSourceEnabled(source.id, isChecked)
            }

            if (!source.isBuiltIn) {
                itemBinding.btnDeleteSource.visibility = View.VISIBLE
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
                "Overlap statistics are computed during compilation. Tap 'Sync Now' (or Recompile) to calculate exact duplicate percentages per list."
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

        MaterialAlertDialogBuilder(requireContext())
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
        MaterialAlertDialogBuilder(requireContext())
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

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
