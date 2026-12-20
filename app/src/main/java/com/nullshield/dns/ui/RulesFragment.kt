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
import androidx.core.content.ContextCompat
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AppDnsPolicy
import com.nullshield.dns.data.DnsRewriteRule
import com.nullshield.dns.data.DomainRule
import com.nullshield.dns.databinding.FragmentRulesBinding
import com.nullshield.dns.databinding.ItemAppEntryBinding
import com.nullshield.dns.databinding.ItemDomainRuleBinding
import com.nullshield.dns.databinding.ItemRewriteRuleBinding
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.Dispatchers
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

    private var _binding: FragmentRulesBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentTab = RulesTab.WHITELIST
    private var pendingOpenApps = false
    private var installedApps: List<AppEntry> = emptyList()
    private var appsLoaded = false
    private var appSearchQuery = ""
    private var showSystemApps = false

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

        binding.btnOpenRuleTester.setOnClickListener {
            DomainTesterDialog.show(requireContext(), app)
        }

        binding.btnClearTempAllows.setOnClickListener {
            app.domainEngine.clearAllTemporaryAllows()
            app.dnsCache.clear()
            Toast.makeText(requireContext(), "Cleared all temporary allows", Toast.LENGTH_SHORT).show()
        }

        binding.cardTempAllows.setOnClickListener { showActiveTempAllowsDialog() }

        domainAdapter = DomainRuleAdapter { rule ->
            if (currentTab == RulesTab.WHITELIST) {
                app.configStore.removeWhitelist(rule.domain)
            } else {
                app.configStore.removeBlacklist(rule.domain)
            }
        }
        binding.rvDomainRules.layoutManager = LinearLayoutManager(requireContext())
        binding.rvDomainRules.adapter = domainAdapter

        rewriteAdapter = RewriteRuleAdapter { rule ->
            app.configStore.removeRewrite(rule.domain)
        }
        binding.rvRewrites.layoutManager = LinearLayoutManager(requireContext())
        binding.rvRewrites.adapter = rewriteAdapter

        appsAdapter = AppsAdapter { entry, nextPolicy ->
            val prevPolicy = app.configStore.getAppPolicy(entry.packageName)
            app.configStore.setAppPolicy(entry.packageName, nextPolicy)
            // Only reload TUN when entering/leaving BYPASS (addDisallowedApplication)
            if (prevPolicy == AppDnsPolicy.BYPASS || nextPolicy == AppDnsPolicy.BYPASS) {
                NullShieldVpnService.reload(requireContext())
            }
            val msg = when (nextPolicy) {
                AppDnsPolicy.FILTER -> "${entry.label}: normal DNS filtering"
                AppDnsPolicy.BYPASS -> "${entry.label}: bypasses VPN filtering"
                AppDnsPolicy.BLOCK_ALL -> "${entry.label}: DNS Kill-Switch ON (all blocked)"
            }
            Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show()
        }
        binding.rvApps.layoutManager = LinearLayoutManager(requireContext())
        binding.rvApps.adapter = appsAdapter

        binding.chipGroupRulesTab.setOnCheckedStateChangeListener { _, checkedIds ->
            currentTab = when (checkedIds.firstOrNull()) {
                R.id.chipTabBlacklist -> RulesTab.BLACKLIST
                R.id.chipTabRewrites -> RulesTab.REWRITES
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

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.configStore.config.collect { cfg ->
                        binding.btnAddDomain.backgroundTintList = ColorStateList.valueOf(cfg.accentColor.primaryHex)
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

        if (pendingOpenApps) {
            pendingOpenApps = false
            binding.chipGroupRulesTab.check(R.id.chipTabApps)
        } else {
            renderTabVisibility()
        }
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
        MaterialAlertDialogBuilder(requireContext())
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
            binding.tvRulePriorityHint.text = "Priority #1: Whitelist always overrides Blacklist, Anti-DoH, Quick Block & external lists."
        } else if (currentTab == RulesTab.BLACKLIST) {
            binding.tvRulePriorityHint.text = "Priority #2: Blacklist overrides external lists (but yields to Whitelist)."
        }
    }

    private fun renderCurrentData() {
        val cfg = app.configStore.current
        when (currentTab) {
            RulesTab.WHITELIST -> {
                domainAdapter.submit(cfg.userWhitelist)
                binding.tvEmptyRules.visibility = if (cfg.userWhitelist.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.BLACKLIST -> {
                domainAdapter.submit(cfg.userBlacklist)
                binding.tvEmptyRules.visibility = if (cfg.userBlacklist.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.REWRITES -> {
                rewriteAdapter.submit(cfg.dnsRewrites)
                binding.tvEmptyRewrites.visibility = if (cfg.dnsRewrites.isEmpty()) View.VISIBLE else View.GONE
            }
            RulesTab.APPS -> {
                binding.tvExcludedAppsCount.text = "${cfg.excludedPackages.size} bypassed · ${cfg.blockedPackages.size} blocked"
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
        val blocked = cfg.blockedPackages
        binding.tvExcludedAppsCount.text = "${excluded.size} bypassed · ${blocked.size} blocked"

        val filtered = installedApps.filter { entry ->
            val hasCustom = entry.packageName in excluded || entry.packageName in blocked
            val sysOk = showSystemApps || !entry.isHeadlessSystem || hasCustom
            val queryOk = appSearchQuery.isEmpty() ||
                entry.label.lowercase(Locale.ROOT).contains(appSearchQuery) ||
                entry.packageName.lowercase(Locale.ROOT).contains(appSearchQuery)
            sysOk && queryOk
        }.sortedWith(
            compareByDescending<AppEntry> {
                when {
                    it.packageName in blocked -> 2
                    it.packageName in excluded -> 1
                    else -> 0
                }
            }.thenBy { it.label.lowercase(Locale.ROOT) }
        )

        appsAdapter.submit(filtered, excluded, blocked)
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

    private class RewriteRuleAdapter(
        private val onDelete: (DnsRewriteRule) -> Unit
    ) : RecyclerView.Adapter<RewriteRuleAdapter.VH>() {

        private var items: List<DnsRewriteRule> = emptyList()

        fun submit(newItems: List<DnsRewriteRule>) {
            items = newItems
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemRewriteRuleBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val rule = items[position]
            holder.binding.tvRewriteDomain.text = rule.domain
            holder.binding.tvRewriteTargetIp.text = "-> ${rule.targetIp}"
            holder.binding.btnDeleteRewrite.setOnClickListener { onDelete(rule) }
        }

        class VH(val binding: ItemRewriteRuleBinding) : RecyclerView.ViewHolder(binding.root)
    }

    private class AppsAdapter(
        private val onPolicyChange: (AppEntry, AppDnsPolicy) -> Unit
    ) : RecyclerView.Adapter<AppsAdapter.VH>() {

        private var items: List<AppEntry> = emptyList()
        private var excludedSet: Set<String> = emptySet()
        private var blockedSet: Set<String> = emptySet()

        fun submit(newItems: List<AppEntry>, excluded: Set<String>, blocked: Set<String>) {
            items = newItems
            excludedSet = excluded
            blockedSet = blocked
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val entry = items[position]
            val ctx = holder.binding.root.context
            holder.binding.ivAppIcon.setImageDrawable(entry.icon)
            holder.binding.tvAppName.text = entry.label
            holder.binding.tvAppPackage.text = entry.packageName

            val policy = when {
                entry.packageName in blockedSet -> AppDnsPolicy.BLOCK_ALL
                entry.packageName in excludedSet -> AppDnsPolicy.BYPASS
                else -> AppDnsPolicy.FILTER
            }

            when (policy) {
                AppDnsPolicy.FILTER -> {
                    holder.binding.btnAppPolicy.text = "FILTER"
                    holder.binding.btnAppPolicy.setBackgroundResource(R.drawable.bg_pill_neutral)
                    holder.binding.btnAppPolicy.setTextColor(ContextCompat.getColor(ctx, R.color.ba_text_secondary))
                }
                AppDnsPolicy.BYPASS -> {
                    holder.binding.btnAppPolicy.text = "BYPASS"
                    holder.binding.btnAppPolicy.setBackgroundResource(R.drawable.bg_pill_allow)
                    holder.binding.btnAppPolicy.setTextColor(ContextCompat.getColor(ctx, R.color.ba_green))
                }
                AppDnsPolicy.BLOCK_ALL -> {
                    holder.binding.btnAppPolicy.text = "BLOCK ALL"
                    holder.binding.btnAppPolicy.setBackgroundResource(R.drawable.bg_pill_block)
                    holder.binding.btnAppPolicy.setTextColor(ContextCompat.getColor(ctx, R.color.ba_danger))
                }
            }

            val cycleClick = View.OnClickListener {
                val next = when (policy) {
                    AppDnsPolicy.FILTER -> AppDnsPolicy.BYPASS
                    AppDnsPolicy.BYPASS -> AppDnsPolicy.BLOCK_ALL
                    AppDnsPolicy.BLOCK_ALL -> AppDnsPolicy.FILTER
                }
                onPolicyChange(entry, next)
            }
            holder.binding.root.setOnClickListener(cycleClick)
            holder.binding.btnAppPolicy.setOnClickListener(cycleClick)
        }

        class VH(val binding: ItemAppEntryBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
