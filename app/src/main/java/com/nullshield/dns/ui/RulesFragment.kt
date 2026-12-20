package com.nullshield.dns.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.DomainRule
import com.nullshield.dns.databinding.FragmentRulesBinding
import com.nullshield.dns.databinding.ItemAppEntryBinding
import com.nullshield.dns.databinding.ItemDomainRuleBinding
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class RulesFragment : Fragment() {

    private enum class RulesTab { WHITELIST, BLACKLIST, APPS }

    private data class AppEntry(
        val packageName: String,
        val label: String,
        val isSystem: Boolean,
        val icon: Drawable
    )

    private var _binding: FragmentRulesBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentTab = RulesTab.WHITELIST
    private var installedApps: List<AppEntry> = emptyList()
    private var appsLoaded = false
    private var appSearchQuery = ""
    private var showSystemApps = false

    private lateinit var domainAdapter: DomainRuleAdapter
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
                Toast.makeText(requireContext(), "Imported $count domains", Toast.LENGTH_SHORT).show()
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

        domainAdapter = DomainRuleAdapter { rule ->
            if (currentTab == RulesTab.WHITELIST) {
                app.configStore.removeWhitelist(rule.domain)
            } else {
                app.configStore.removeBlacklist(rule.domain)
            }
        }

        binding.rvDomainRules.layoutManager = LinearLayoutManager(requireContext())
        binding.rvDomainRules.adapter = domainAdapter

        appsAdapter = AppsAdapter { pkg, excluded ->
            app.configStore.setAppExcluded(pkg, excluded)
            NullShieldVpnService.reload(requireContext())
        }

        binding.rvApps.layoutManager = LinearLayoutManager(requireContext())
        binding.rvApps.adapter = appsAdapter

        binding.chipGroupRulesTab.setOnCheckedStateChangeListener { _, checkedIds ->
            currentTab = when (checkedIds.firstOrNull()) {
                R.id.chipTabBlacklist -> RulesTab.BLACKLIST
                R.id.chipTabApps -> RulesTab.APPS
                else -> RulesTab.WHITELIST
            }
            renderTabVisibility()
            renderCurrentData()
        }

        binding.btnAddDomain.setOnClickListener {
            val raw = binding.etAddDomain.text?.toString() ?: ""
            val includeSub = binding.switchIncludeSubdomains.isChecked
            val ok = if (currentTab == RulesTab.WHITELIST) {
                app.configStore.addWhitelist(raw, includeSub)
            } else {
                app.configStore.addBlacklist(raw, includeSub)
            }
            if (ok) {
                binding.etAddDomain.text?.clear()
            } else {
                Toast.makeText(requireContext(), "Enter a valid domain (e.g. example.com)", Toast.LENGTH_SHORT).show()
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

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.configStore.config.collect { cfg ->
                    binding.btnAddDomain.backgroundTintList = ColorStateList.valueOf(cfg.accentColor.primaryHex)
                    renderCurrentData()
                }
            }
        }

        renderTabVisibility()
    }

    private fun renderTabVisibility() {
        if (currentTab == RulesTab.APPS) {
            binding.panelDomainRules.visibility = View.GONE
            binding.panelApps.visibility = View.VISIBLE
            if (!appsLoaded) loadInstalledApps()
        } else {
            binding.panelDomainRules.visibility = View.VISIBLE
            binding.panelApps.visibility = View.GONE
            binding.tvRulePriorityHint.text = if (currentTab == RulesTab.WHITELIST) {
                "Priority #1: Whitelist always overrides Blacklist and external blocklists."
            } else {
                "Priority #2: Blacklist overrides external lists (but yields to Whitelist)."
            }
        }
    }

    private fun renderCurrentData() {
        val cfg = app.configStore.current
        if (currentTab == RulesTab.WHITELIST) {
            domainAdapter.submit(cfg.userWhitelist)
            binding.tvEmptyRules.visibility = if (cfg.userWhitelist.isEmpty()) View.VISIBLE else View.GONE
        } else if (currentTab == RulesTab.BLACKLIST) {
            domainAdapter.submit(cfg.userBlacklist)
            binding.tvEmptyRules.visibility = if (cfg.userBlacklist.isEmpty()) View.VISIBLE else View.GONE
        } else {
            binding.tvExcludedAppsCount.text = "${cfg.excludedPackages.size} apps bypassed"
            renderAppsList()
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
                        AppEntry(
                            packageName = info.packageName,
                            label = pm.getApplicationLabel(info).toString(),
                            isSystem = isSys,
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
        val excluded = app.configStore.current.excludedPackages
        binding.tvExcludedAppsCount.text = "${excluded.size} apps bypassed"

        val filtered = installedApps.filter { entry ->
            val sysOk = showSystemApps || !entry.isSystem || entry.packageName in excluded
            val queryOk = appSearchQuery.isEmpty() ||
                entry.label.lowercase(Locale.ROOT).contains(appSearchQuery) ||
                entry.packageName.lowercase(Locale.ROOT).contains(appSearchQuery)
            sysOk && queryOk
        }.sortedWith(
            compareByDescending<AppEntry> { it.packageName in excluded }
                .thenBy { it.label.lowercase(Locale.ROOT) }
        )

        appsAdapter.submit(filtered, excluded)
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class DomainRuleAdapter(
        private val onDelete: (DomainRule) -> Unit
    ) : RecyclerView.Adapter<DomainRuleAdapter.VH>() {

        private var items: List<DomainRule> = emptyList()

        fun submit(newItems: List<DomainRule>) {
            items = newItems
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemDomainRuleBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val rule = items[position]
            holder.binding.tvRuleDomain.text = if (rule.includeSubdomains) "*.${rule.domain}" else rule.domain
            holder.binding.tvRuleScope.text = if (rule.includeSubdomains) "Domain + all subdomains" else "Exact domain only"
            holder.binding.btnDeleteRule.setOnClickListener { onDelete(rule) }
        }

        class VH(val binding: ItemDomainRuleBinding) : RecyclerView.ViewHolder(binding.root)
    }

    private class AppsAdapter(
        private val onToggle: (String, Boolean) -> Unit
    ) : RecyclerView.Adapter<AppsAdapter.VH>() {

        private var items: List<AppEntry> = emptyList()
        private var excludedSet: Set<String> = emptySet()

        fun submit(newItems: List<AppEntry>, excluded: Set<String>) {
            items = newItems
            excludedSet = excluded
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val entry = items[position]
            holder.binding.ivAppIcon.setImageDrawable(entry.icon)
            holder.binding.tvAppName.text = entry.label
            holder.binding.tvAppPackage.text = entry.packageName

            holder.binding.switchBypassApp.setOnCheckedChangeListener(null)
            holder.binding.switchBypassApp.isChecked = entry.packageName in excludedSet
            holder.binding.switchBypassApp.setOnCheckedChangeListener { _, isChecked ->
                onToggle(entry.packageName, isChecked)
            }
        }

        class VH(val binding: ItemAppEntryBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
