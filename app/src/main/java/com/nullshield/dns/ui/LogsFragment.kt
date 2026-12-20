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
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.databinding.FragmentLogsBinding
import com.nullshield.dns.databinding.ItemLogEntryBinding
import com.nullshield.dns.vpn.NullShieldVpnService
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class LogsFragment : Fragment() {

    private enum class LogFilter { ALL, BLOCKED, ALLOWED }

    private var _binding: FragmentLogsBinding? = null
    private val binding get() = _binding!!

    private val app: NullShieldApp
        get() = requireActivity().application as NullShieldApp

    private var currentFilter = LogFilter.ALL
    private var selectedAppPkg: String = ""
    private var selectedAppLabel: String = ""
    private var searchQuery = ""
    private var allEntries: List<DnsLogEntry> = emptyList()

    private val iconCache = LruCache<String, Drawable>(64)
    private lateinit var adapter: LogAdapter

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

        adapter = LogAdapter(
            iconResolver = { pkg -> resolveIcon(pkg) },
            onQuickAction = { entry ->
                if (entry.action == DnsAction.BLOCKED) {
                    app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                    Toast.makeText(requireContext(), "Allowed: ${entry.domain}", Toast.LENGTH_SHORT).show()
                } else {
                    app.configStore.addBlacklist(entry.domain, includeSubdomains = false)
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

        binding.btnFilterApp.setOnClickListener { showAppFilterDialog() }

        binding.btnClearLog.setOnClickListener {
            app.activityLog.clearLog()
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.activityLog.entries.collect { entries ->
                    allEntries = entries
                    binding.tvLogCount.text = "${entries.size} / 500"
                    applyFilter()
                }
            }
        }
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
                    selectedAppLabel = ""
                    binding.btnFilterApp.text = "APP: ALL"
                } else {
                    val chosen = sortedApps[which - 1]
                    selectedAppPkg = chosen.key
                    selectedAppLabel = chosen.value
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
        adapter.submit(filtered)
        binding.tvEmptyActivity.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun showDomainOptionsDialog(entry: DnsLogEntry) {
        val items = mutableListOf(
            "Allow exact (${entry.domain})",
            "Allow domain + subdomains (*.${entry.domain})",
            "Block exact (${entry.domain})",
            "Block domain + subdomains (*.${entry.domain})",
            "Test rule for ${entry.domain}",
            "Copy domain"
        )
        val hasBypassableApp = entry.appPackage.isNotBlank() && entry.appPackage != "android"
        if (hasBypassableApp) {
            items.add("Bypass app (${entry.appLabel.ifBlank { entry.appPackage }})")
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle(entry.domain)
            .setItems(items.toTypedArray()) { _, which ->
                when (which) {
                    0 -> {
                        app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Whitelisted exact: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    1 -> {
                        app.configStore.addWhitelist(entry.domain, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Whitelisted *.${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    2 -> {
                        app.configStore.addBlacklist(entry.domain, includeSubdomains = false)
                        Toast.makeText(requireContext(), "Blacklisted exact: ${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    3 -> {
                        app.configStore.addBlacklist(entry.domain, includeSubdomains = true)
                        Toast.makeText(requireContext(), "Blacklisted *.${entry.domain}", Toast.LENGTH_SHORT).show()
                    }
                    4 -> {
                        DomainTesterDialog.show(requireContext(), app, entry.domain)
                    }
                    5 -> {
                        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("domain", entry.domain))
                        Toast.makeText(requireContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show()
                    }
                    6 -> if (hasBypassableApp) {
                        app.configStore.setAppExcluded(entry.appPackage, true)
                        NullShieldVpnService.reload(requireContext())
                        Toast.makeText(
                            requireContext(),
                            "${entry.appLabel.ifBlank { entry.appPackage }} now bypasses filtering",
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
        private val iconResolver: (String) -> Drawable?,
        private val onQuickAction: (DnsLogEntry) -> Unit,
        private val onRowClick: (DnsLogEntry) -> Unit
    ) : RecyclerView.Adapter<LogAdapter.VH>() {

        private var items: List<DnsLogEntry> = emptyList()
        private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

        fun submit(newItems: List<DnsLogEntry>) {
            items = newItems
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemLogEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val entry = items[position]
            val ctx = holder.binding.root.context
            holder.binding.tvLogDomain.text = entry.domain
            val ts = timeFmt.format(Date(entry.timestampMs))
            val appPart = if (entry.appLabel.isNotBlank()) " · ${entry.appLabel}" else ""
            holder.binding.tvLogMeta.text = "$ts$appPart · ${entry.queryType} · ${entry.latencyMs}ms · ${entry.reason.name}"

            val icon = iconResolver(entry.appPackage)
            if (icon != null) {
                holder.binding.ivLogAppIcon.setImageDrawable(icon)
                holder.binding.ivLogAppIcon.visibility = View.VISIBLE
            } else {
                holder.binding.ivLogAppIcon.visibility = View.GONE
            }

            if (entry.action == DnsAction.BLOCKED) {
                holder.binding.viewStatusIndicator.setBackgroundColor(ContextCompat.getColor(ctx, R.color.ba_danger))
                holder.binding.btnQuickAction.text = "ALLOW"
                holder.binding.btnQuickAction.setBackgroundResource(R.drawable.bg_pill_allow)
                holder.binding.btnQuickAction.setTextColor(ContextCompat.getColor(ctx, R.color.ba_green))
            } else {
                holder.binding.viewStatusIndicator.setBackgroundColor(ContextCompat.getColor(ctx, R.color.ba_green))
                holder.binding.btnQuickAction.text = "BLOCK"
                holder.binding.btnQuickAction.setBackgroundResource(R.drawable.bg_pill_block)
                holder.binding.btnQuickAction.setTextColor(ContextCompat.getColor(ctx, R.color.ba_danger))
            }

            holder.binding.btnQuickAction.setOnClickListener { onQuickAction(entry) }
            holder.binding.root.setOnClickListener { onRowClick(entry) }
        }

        class VH(val binding: ItemLogEntryBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
