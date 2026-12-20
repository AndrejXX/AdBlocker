package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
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
    private var searchQuery = ""
    private var allEntries: List<DnsLogEntry> = emptyList()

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

    private fun applyFilter() {
        val filtered = allEntries.filter { entry ->
            val matchesTab = when (currentFilter) {
                LogFilter.ALL -> true
                LogFilter.BLOCKED -> entry.action == DnsAction.BLOCKED
                LogFilter.ALLOWED -> entry.action == DnsAction.ALLOWED
            }
            val matchesQuery = searchQuery.isEmpty() || entry.domain.contains(searchQuery)
            matchesTab && matchesQuery
        }
        adapter.submit(filtered)
        binding.tvEmptyActivity.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun showDomainOptionsDialog(entry: DnsLogEntry) {
        val items = arrayOf(
            "Allow exact (${entry.domain})",
            "Allow domain + subdomains (*.${entry.domain})",
            "Block exact (${entry.domain})",
            "Block domain + subdomains (*.${entry.domain})",
            "Copy domain"
        )
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(entry.domain)
            .setItems(items) { _, which ->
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
                        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("domain", entry.domain))
                        Toast.makeText(requireContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show()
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
            holder.binding.tvLogMeta.text = "$ts · ${entry.queryType} · ${entry.latencyMs}ms · ${entry.reason.name}"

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
