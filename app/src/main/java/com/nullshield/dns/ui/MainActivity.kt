package com.nullshield.dns.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.ImageView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.data.AccentColor
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.databinding.ActivityMainBinding
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val app: NullShieldApp
        get() = application as NullShieldApp

    private var activeTabIndex = TAB_HOME
    private var currentAccent: AccentColor = AccentColor.GREEN

    private lateinit var tabContainers: List<View>
    private lateinit var tabIcons: List<ImageView>
    private lateinit var tabLabels: List<TextView>

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnAndEnsureLists()
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        launchVpnConsentOrStart()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        tabContainers = listOf(
            binding.tabHome,
            binding.tabFilters,
            binding.tabRules,
            binding.tabLogs,
            binding.tabSettings
        )
        tabIcons = listOf(
            binding.ivTabHome,
            binding.ivTabFilters,
            binding.ivTabRules,
            binding.ivTabLogs,
            binding.ivTabSettings
        )
        tabLabels = listOf(
            binding.tvTabHome,
            binding.tvTabFilters,
            binding.tvTabRules,
            binding.tvTabLogs,
            binding.tvTabSettings
        )

        if (savedInstanceState == null) {
            supportFragmentManager.beginTransaction()
                .add(R.id.fragmentContainer, HomeFragment(), tagForIndex(TAB_HOME))
                .commit()
        } else {
            activeTabIndex = savedInstanceState.getInt(STATE_ACTIVE_TAB, TAB_HOME)
        }

        tabContainers.forEachIndexed { index, view ->
            view.setOnClickListener {
                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                navigateToTab(index)
            }
        }

        binding.capsuleTabsRow.post {
            positionCapsuleIndicator(activeTabIndex, animate = false)
            updateCapsuleColors()
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.configStore.config.collect { cfg ->
                    if (cfg.accentColor != currentAccent) {
                        currentAccent = cfg.accentColor
                        updateCapsuleColors()
                    }
                }
            }
        }

        currentAccent = app.configStore.current.accentColor
        handleIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        RuntimeState.refreshSystemNetworkFlags(this)
        app.shizukuManager.refreshStatusSync()
        lifecycleScope.launch {
            app.shizukuManager.refreshExtendedSystemState()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_ACTIVE_TAB, activeTabIndex)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_REQUEST_VPN, false) == true) {
            intent.removeExtra(EXTRA_REQUEST_VPN)
            requestStartVpn()
        }
    }

    fun navigateToTab(index: Int) {
        if (index !in 0..4) return
        if (index == activeTabIndex) {
            positionCapsuleIndicator(index, animate = false)
            return
        }
        val fm = supportFragmentManager
        val tx = fm.beginTransaction()
        fm.findFragmentByTag(tagForIndex(activeTabIndex))?.let { tx.hide(it) }

        val targetTag = tagForIndex(index)
        var target = fm.findFragmentByTag(targetTag)
        if (target == null) {
            target = createFragment(index)
            tx.add(R.id.fragmentContainer, target, targetTag)
        } else {
            tx.show(target)
        }
        tx.commit()
        activeTabIndex = index
        positionCapsuleIndicator(index, animate = true)
        updateCapsuleColors()
    }

    private fun positionCapsuleIndicator(index: Int, animate: Boolean) {
        val rowWidth = binding.capsuleTabsRow.width
        if (rowWidth <= 0) return
        val tabWidth = rowWidth / 5f
        val lp = binding.capsuleIndicator.layoutParams
        val targetWidth = tabWidth.toInt()
        if (lp.width != targetWidth) {
            lp.width = targetWidth
            binding.capsuleIndicator.layoutParams = lp
        }
        val targetX = index * tabWidth
        if (animate) {
            binding.capsuleIndicator.animate()
                .translationX(targetX)
                .setDuration(220L)
                .setInterpolator(DecelerateInterpolator(1.6f))
                .start()
        } else {
            binding.capsuleIndicator.translationX = targetX
        }
    }

    private fun updateCapsuleColors() {
        val activeColor = currentAccent.primaryHex
        val containerColor = currentAccent.containerHex
        val inactiveColor = ContextCompat.getColor(this, R.color.ba_text_secondary)

        val pillBg = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = resources.displayMetrics.density * 24f
            setColor(containerColor)
        }
        binding.capsuleIndicator.background = pillBg

        for (i in 0..4) {
            val selected = (i == activeTabIndex)
            val tint = if (selected) activeColor else inactiveColor
            tabIcons[i].setColorFilter(tint)
            tabLabels[i].setTextColor(tint)
            tabLabels[i].alpha = if (selected) 1.0f else 0.85f
        }
    }

    private fun createFragment(index: Int): Fragment = when (index) {
        TAB_FILTERS -> FiltersFragment()
        TAB_RULES -> RulesFragment()
        TAB_LOGS -> LogsFragment()
        TAB_SETTINGS -> SettingsFragment()
        else -> HomeFragment()
    }

    private fun tagForIndex(index: Int): String = when (index) {
        TAB_FILTERS -> "tab_filters"
        TAB_RULES -> "tab_rules"
        TAB_LOGS -> "tab_logs"
        TAB_SETTINGS -> "tab_settings"
        else -> "tab_home"
    }

    fun requestStartVpn() {
        // Ensure routing mode is LOCAL_VPN when explicitly starting VPN
        if (app.configStore.current.routingMode != RoutingMode.LOCAL_VPN) {
            app.configStore.update { it.copy(routingMode = RoutingMode.LOCAL_VPN) }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        launchVpnConsentOrStart()
    }

    private fun launchVpnConsentOrStart() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            startVpnAndEnsureLists()
        }
    }

    private fun startVpnAndEnsureLists() {
        NullShieldVpnService.start(this)
        if (!app.domainEngine.hasCompiledDatabaseOnDisk() && !app.listSyncManager.syncState.value.isSyncing) {
            app.appScope.launch {
                app.listSyncManager.syncAll(forceRecompile = true)
            }
        }
    }

    companion object {
        const val EXTRA_REQUEST_VPN = "extra_request_vpn"
        private const val STATE_ACTIVE_TAB = "active_tab_index"

        const val TAB_HOME = 0
        const val TAB_FILTERS = 1
        const val TAB_RULES = 2
        const val TAB_LOGS = 3
        const val TAB_SETTINGS = 4
    }
}
