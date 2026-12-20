package com.nullshield.dns.ui

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.provider.Settings
import android.text.format.DateUtils
import android.view.HapticFeedbackConstants
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AccentColor
import com.nullshield.dns.data.AppConfig
import com.nullshield.dns.data.BlockMode
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsLogEntry
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.UpstreamPresets
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.databinding.FragmentHomeBinding
import com.nullshield.dns.databinding.ItemRecentBlockedBinding
import com.nullshield.dns.databinding.SheetRoutingModeBinding
import com.nullshield.dns.shizuku.ShizukuStatus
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

    private var pulseAnimator: AnimatorSet? = null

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

        binding.powerButtonContainer.setOnClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
            handlePowerButtonClick()
        }

        binding.btnRoutingModePill.setOnClickListener {
            showRoutingModeBottomSheet()
        }

        binding.pillShizuku.setOnClickListener {
            (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_SETTINGS)
        }

        binding.btnPause5.setOnClickListener { NullShieldVpnService.pause(requireContext(), 5) }
        binding.btnPause15.setOnClickListener { NullShieldVpnService.pause(requireContext(), 15) }
        binding.btnPause60.setOnClickListener { NullShieldVpnService.pause(requireContext(), 60) }
        binding.btnResumeNow.setOnClickListener { NullShieldVpnService.resume(requireContext()) }

        binding.btnFixPrivateDnsShizuku.setOnClickListener {
            viewLifecycleOwner.lifecycleScope.launch {
                val ok = app.shizukuManager.disablePrivateDnsForVpn()
                Toast.makeText(
                    requireContext(),
                    if (ok) "Private DNS turned off via Shizuku" else "Shizuku command failed",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }

        binding.btnOpenNetworkSettings.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            }
        }

        binding.cardActiveDns.setOnClickListener {
            (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_SETTINGS)
        }

        binding.btnQuickSyncHome.setOnClickListener {
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = false)
            }
        }

        binding.btnViewAllLogs.setOnClickListener {
            (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_LOGS)
        }

        observeAll()
    }

    override fun onResume() {
        super.onResume()
        RuntimeState.refreshSystemNetworkFlags(requireContext())
        app.activityLog.forceRefreshFlows()
    }

    private fun handlePowerButtonClick() {
        val cfg = app.configStore.current
        val rt = RuntimeState.current

        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                if (rt.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
                    viewLifecycleOwner.lifecycleScope.launch {
                        app.shizukuManager.disableVpnFreePrivateDns()
                        Toast.makeText(requireContext(), "Shizuku Private DNS disabled", Toast.LENGTH_SHORT).show()
                    }
                } else {
                    NullShieldVpnService.stop(requireContext())
                }
            }
            VpnStatus.PAUSED -> {
                NullShieldVpnService.resume(requireContext())
            }
            VpnStatus.INACTIVE -> {
                if (cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
                    val shizuku = app.shizukuManager.refreshStatusSync()
                    if (!shizuku.isReady) {
                        Toast.makeText(
                            requireContext(),
                            "Shizuku not ready — switching to Local DNS-only VPN",
                            Toast.LENGTH_SHORT
                        ).show()
                        (activity as? MainActivity)?.requestStartVpn()
                    } else {
                        viewLifecycleOwner.lifecycleScope.launch {
                            val ok = app.shizukuManager.enableVpnFreePrivateDns(cfg.shizukuDotHost)
                            if (ok) {
                                Toast.makeText(
                                    requireContext(),
                                    "Private DNS set to ${cfg.shizukuDotHost}",
                                    Toast.LENGTH_SHORT
                                ).show()
                            } else {
                                val err = app.shizukuManager.status.value.lastError.ifBlank {
                                    "Android blocked ADB settings write."
                                }
                                showShizukuPrivateDnsErrorDialog(err)
                            }
                        }
                    }
                } else {
                    (activity as? MainActivity)?.requestStartVpn()
                }
            }
        }
    }

    private fun showRoutingModeBottomSheet() {
        val ctx = requireContext()
        val cfg = app.configStore.current
        val shizuku = app.shizukuManager.refreshStatusSync()
        val accent = cfg.accentColor

        val dialog = BottomSheetDialog(ctx)
        val sheet = SheetRoutingModeBinding.inflate(layoutInflater)
        dialog.setContentView(sheet.root)

        val isVpnSelected = cfg.routingMode == RoutingMode.LOCAL_VPN
        sheet.badgeModeVpn.text = if (isVpnSelected) "SELECTED" else "SELECT"
        sheet.badgeModeVpn.setTextColor(if (isVpnSelected) accent.primaryHex else ContextCompat.getColor(ctx, R.color.ba_text_secondary))

        if (shizuku.isReady) {
            sheet.tvModeShizukuDesc.text =
                "Leaves Android VPN slot free. Uses Shizuku ADB to set system Private DNS to ${cfg.shizukuDotHost}."
            sheet.badgeModeShizuku.text = if (!isVpnSelected) "SELECTED" else "READY"
            sheet.badgeModeShizuku.setTextColor(
                if (!isVpnSelected) accent.primaryHex else ContextCompat.getColor(ctx, R.color.ba_blue)
            )
        } else {
            sheet.tvModeShizukuDesc.text =
                "Requires Shizuku running via Wireless Debugging (${shizuku.privilegeLabel}). Open Settings to connect."
            sheet.badgeModeShizuku.text = "SETUP"
            sheet.badgeModeShizuku.setTextColor(ContextCompat.getColor(ctx, R.color.ba_orange))
        }

        sheet.optionModeVpn.setOnClickListener {
            dialog.dismiss()
            if (RuntimeState.current.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS &&
                RuntimeState.current.vpnStatus == VpnStatus.ACTIVE
            ) {
                viewLifecycleOwner.lifecycleScope.launch {
                    app.shizukuManager.disableVpnFreePrivateDns()
                    app.configStore.update { it.copy(routingMode = RoutingMode.LOCAL_VPN) }
                    (activity as? MainActivity)?.requestStartVpn()
                }
            } else {
                app.configStore.update { it.copy(routingMode = RoutingMode.LOCAL_VPN) }
            }
        }

        sheet.optionModeShizuku.setOnClickListener {
            dialog.dismiss()
            if (!shizuku.isReady) {
                Toast.makeText(ctx, "Authorize Shizuku in Settings first", Toast.LENGTH_SHORT).show()
                (activity as? MainActivity)?.navigateToTab(MainActivity.TAB_SETTINGS)
                return@setOnClickListener
            }
            val wasVpnActive = RuntimeState.current.vpnStatus != VpnStatus.INACTIVE &&
                RuntimeState.current.activeRoutingMode == RoutingMode.LOCAL_VPN
            if (wasVpnActive) {
                NullShieldVpnService.stop(ctx)
            }
            app.configStore.update { it.copy(routingMode = RoutingMode.SHIZUKU_PRIVATE_DNS) }
            if (wasVpnActive) {
                viewLifecycleOwner.lifecycleScope.launch {
                    app.shizukuManager.enableVpnFreePrivateDns(cfg.shizukuDotHost)
                }
            }
        }

        dialog.show()
    }

    private fun observeAll() {
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    RuntimeState.state.collect { rt ->
                        renderHeroAndWarnings(rt, app.configStore.current, app.shizukuManager.status.value)
                    }
                }
                launch {
                    app.shizukuManager.status.collect { st ->
                        renderShizukuPill(st, app.configStore.current.accentColor)
                        renderHeroAndWarnings(RuntimeState.current, app.configStore.current, st)
                    }
                }
                launch {
                    app.configStore.config.collect { cfg ->
                        renderConfig(cfg)
                        renderShizukuPill(app.shizukuManager.status.value, cfg.accentColor)
                        renderHeroAndWarnings(RuntimeState.current, cfg, app.shizukuManager.status.value)
                    }
                }
                launch {
                    app.activityLog.stats.collect { st ->
                        binding.tvBlockedToday.text = numFmt.format(st.blockedToday)
                        binding.tvTotalQueries.text = numFmt.format(st.totalQueriesToday)
                        binding.tvBlockRatePercent.text = String.format(Locale.US, "%.1f%%", st.blockRatePercent)
                        binding.pbBlockRate.progress = (st.blockRatePercent * 10.0).toInt().coerceIn(0, 1000)
                        binding.tvCacheHitRate.text = String.format(Locale.US, "%.1f%%", st.cacheHitPercent)
                        updateDnsSubMeta(app.configStore.current, st.lastLatencyMs)
                    }
                }
                launch {
                    app.activityLog.entries.collect { entries ->
                        renderRecentBlocked(entries, app.configStore.current.accentColor)
                    }
                }
                launch {
                    app.listSyncManager.syncState.collect { sync ->
                        binding.btnQuickSyncHome.isEnabled = !sync.isSyncing
                        binding.btnQuickSyncHome.text = if (sync.isSyncing) "SYNC…" else "SYNC"
                    }
                }
                // Live pause countdown ticker
                launch {
                    while (isActive) {
                        val rt = RuntimeState.current
                        if (rt.vpnStatus == VpnStatus.PAUSED && rt.pauseUntilMs > 0L) {
                            val remainSec = ((rt.pauseUntilMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
                            binding.tvStatusSubtitle.text = String.format(
                                Locale.US,
                                "Pass-through active · Auto-resumes in %02d:%02d",
                                remainSec / 60L,
                                remainSec % 60L
                            )
                        }
                        delay(1000L)
                    }
                }
            }
        }
    }

    private fun renderConfig(cfg: AppConfig) {
        val accent = cfg.accentColor
        binding.tvProfileBadge.text = cfg.profile.name
        binding.tvRoutingModePill.text = if (cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
            getString(R.string.mode_shizuku_label)
        } else {
            getString(R.string.mode_vpn_label)
        }

        val rulesCount = app.domainEngine.compiledRuleCount.takeIf { it > 0 } ?: cfg.compiledRuleCount
        binding.tvActiveRules.text = numFmt.format(rulesCount)
        binding.tvBlockRateSub.text = "${numFmt.format(rulesCount)} compiled rules"
        binding.tvLastSync.text = if (cfg.lastGlobalSyncMs > 0L) {
            DateUtils.getRelativeTimeSpanString(
                cfg.lastGlobalSyncMs,
                System.currentTimeMillis(),
                DateUtils.MINUTE_IN_MILLIS
            )
        } else {
            "Not synced yet"
        }

        if (cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
            binding.tvUpstreamSummary.text = cfg.shizukuDotHost
        } else {
            binding.tvUpstreamSummary.text = UpstreamPresets.resolve(cfg).name
        }
        updateDnsSubMeta(cfg, app.activityLog.stats.value.lastLatencyMs)

        // Apply selected BlockAds accent color to Home widgets
        binding.ivBlockRateShield.setColorFilter(accent.primaryHex)
        binding.pbBlockRate.progressTintList = ColorStateList.valueOf(accent.primaryHex)
        binding.btnViewAllLogs.setTextColor(accent.primaryHex)
        binding.btnResumeNow.setTextColor(accent.primaryHex)
        binding.btnResumeNow.strokeColor = ColorStateList.valueOf(accent.primaryHex)
    }

    private fun updateDnsSubMeta(cfg: AppConfig, lastLatencyMs: Long) {
        if (cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
            binding.tvDnsSubMeta.text = "System DoT · VPN slot free"
        } else {
            val modeStr = if (cfg.blockMode == BlockMode.ZERO_IP) "0.0.0.0 / ::" else "NXDOMAIN"
            binding.tvDnsSubMeta.text = if (lastLatencyMs > 0) {
                "${lastLatencyMs}ms · Block: $modeStr"
            } else {
                "Block: $modeStr"
            }
        }
    }

    private fun renderShizukuPill(st: ShizukuStatus, accent: AccentColor) {
        val ctx = requireContext()
        if (st.isReady) {
            binding.ivShizukuDot.setColorFilter(accent.primaryHex)
            binding.tvShizukuPill.setTextColor(accent.primaryHex)
            binding.tvShizukuPill.text = if (st.uid == 0) "SHIZUKU ROOT" else "SHIZUKU ADB"
        } else {
            val muted = ContextCompat.getColor(ctx, R.color.ba_text_tertiary)
            binding.ivShizukuDot.setColorFilter(muted)
            binding.tvShizukuPill.setTextColor(muted)
            binding.tvShizukuPill.text = "SHIZUKU OFF"
        }
    }

    private fun renderHeroAndWarnings(rt: RuntimeSnapshot, cfg: AppConfig, shizuku: ShizukuStatus) {
        val ctx = requireContext()
        val accent = cfg.accentColor
        val danger = ContextCompat.getColor(ctx, R.color.ba_danger)
        val orange = ContextCompat.getColor(ctx, R.color.ba_orange)
        val surface = ContextCompat.getColor(ctx, R.color.ba_surface)

        // Show Private DNS warning ONLY in Local VPN mode (in VPN-Free mode Private DNS is intentional!)
        val showPrivateDnsWarning = rt.privateDnsActive &&
            cfg.routingMode == RoutingMode.LOCAL_VPN &&
            rt.activeRoutingMode == RoutingMode.LOCAL_VPN
        binding.cardPrivateDnsWarning.visibility = if (showPrivateDnsWarning) View.VISIBLE else View.GONE
        binding.btnFixPrivateDnsShizuku.visibility = if (showPrivateDnsWarning && shizuku.isReady) View.VISIBLE else View.GONE
        binding.cardCaptivePortal.visibility = if (rt.captivePortalDetected) View.VISIBLE else View.GONE

        val ringColor: Int
        val pulseAlpha: Float

        when (rt.vpnStatus) {
            VpnStatus.ACTIVE -> {
                ringColor = accent.primaryHex
                pulseAlpha = 0.24f
                if (rt.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS) {
                    binding.tvStatusHeader.setText(R.string.status_vpn_free)
                    binding.tvStatusSubtitle.text = "System DoT (${cfg.shizukuDotHost}) · VPN slot free"
                    binding.rowPauseControls.visibility = View.GONE
                } else {
                    binding.tvStatusHeader.setText(R.string.status_protected)
                    binding.tvStatusSubtitle.setText(R.string.subtitle_vpn_active)
                    binding.rowPauseControls.visibility = View.VISIBLE
                }
                binding.tvStatusHeader.setTextColor(accent.primaryHex)
                binding.btnResumeNow.visibility = View.GONE
                startPulseAnimation()
            }
            VpnStatus.PAUSED -> {
                ringColor = orange
                pulseAlpha = 0.16f
                binding.tvStatusHeader.setText(R.string.status_paused)
                binding.tvStatusHeader.setTextColor(orange)
                binding.rowPauseControls.visibility = View.GONE
                binding.btnResumeNow.visibility = View.VISIBLE
                stopPulseAnimation()
            }
            VpnStatus.INACTIVE -> {
                ringColor = danger
                pulseAlpha = 0.14f
                binding.tvStatusHeader.setText(R.string.status_unprotected)
                binding.tvStatusHeader.setTextColor(danger)
                binding.tvStatusSubtitle.setText(R.string.subtitle_inactive)
                binding.rowPauseControls.visibility = View.GONE
                binding.btnResumeNow.visibility = View.GONE
                stopPulseAnimation()
            }
        }

        val dp = resources.displayMetrics.density
        binding.viewPowerCore.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(surface)
            setStroke((3f * dp).toInt(), ringColor)
        }
        binding.ivPowerIcon.setColorFilter(ringColor)

        val alphaInt = (pulseAlpha * 255).toInt().coerceIn(0, 255)
        val glowColor = Color.argb(alphaInt, Color.red(ringColor), Color.green(ringColor), Color.blue(ringColor))
        binding.viewPowerPulse.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(glowColor)
        }
    }

    private fun startPulseAnimation() {
        if (pulseAnimator?.isRunning == true) return
        val sx = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.SCALE_X, 0.92f, 1.12f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        val sy = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.SCALE_Y, 0.92f, 1.12f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        val al = ObjectAnimator.ofFloat(binding.viewPowerPulse, View.ALPHA, 0.35f, 0.95f).apply {
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            duration = 1600L
        }
        pulseAnimator = AnimatorSet().apply {
            interpolator = AccelerateDecelerateInterpolator()
            playTogether(sx, sy, al)
            start()
        }
    }

    private fun stopPulseAnimation() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        binding.viewPowerPulse.scaleX = 1f
        binding.viewPowerPulse.scaleY = 1f
        binding.viewPowerPulse.alpha = 0.6f
    }

    private fun renderRecentBlocked(entries: List<DnsLogEntry>, accent: AccentColor) {
        val recent = entries.asSequence()
            .filter { it.action == DnsAction.BLOCKED }
            .take(5)
            .toList()

        binding.containerRecentBlocked.removeAllViews()
        if (recent.isEmpty()) {
            binding.tvEmptyRecentBlocked.visibility = View.VISIBLE
            return
        }
        binding.tvEmptyRecentBlocked.visibility = View.GONE

        val inflater = LayoutInflater.from(requireContext())
        for (entry in recent) {
            val row = ItemRecentBlockedBinding.inflate(inflater, binding.containerRecentBlocked, false)
            row.tvRecentDomain.text = entry.domain
            val ts = timeFmt.format(Date(entry.timestampMs))
            row.tvRecentMeta.text = "$ts · ${entry.queryType} · ${entry.reason.name}"
            row.btnRecentAllow.setTextColor(accent.primaryHex)
            row.btnRecentAllow.setOnClickListener {
                app.configStore.addWhitelist(entry.domain, includeSubdomains = false)
                Toast.makeText(requireContext(), "Allowed: ${entry.domain}", Toast.LENGTH_SHORT).show()
            }
            binding.containerRecentBlocked.addView(row.root)
        }
    }

    private fun showShizukuPrivateDnsErrorDialog(errorDetail: String) {
        if (!isAdded) return
        val msg = buildString {
            appendLine("NullShield could not change Android Private DNS via Shizuku.")
            appendLine()
            appendLine("On Xiaomi / HyperOS / MIUI devices, you must enable:")
            appendLine("Developer options -> USB debugging (Security settings)")
            appendLine()
            append("Details: ")
            append(errorDetail)
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Shizuku Permission Blocked")
            .setMessage(msg)
            .setPositiveButton("Developer Options") { _, _ ->
                try {
                    startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
                } catch (_: Exception) {
                    startActivity(Intent(Settings.ACTION_SETTINGS))
                }
            }
            .setNeutralButton("Private DNS") { _, _ ->
                try {
                    startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                } catch (_: Exception) {
                    startActivity(Intent(Settings.ACTION_SETTINGS))
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    override fun onDestroyView() {
        stopPulseAnimation()
        super.onDestroyView()
        _binding = null
    }
}
