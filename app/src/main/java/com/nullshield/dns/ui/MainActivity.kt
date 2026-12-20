package com.nullshield.dns.ui

import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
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
    private var isUnlockedThisSession = false
    private var lastBackgroundMs = 0L
    private var authInProgress = false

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

    private val lockCredentialLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        authInProgress = false
        if (result.resultCode == RESULT_OK) {
            onUnlockSuccess()
        } else {
            binding.lockOverlay.visibility = View.VISIBLE
        }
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
            isUnlockedThisSession = savedInstanceState.getBoolean(STATE_UNLOCKED, false)
        }

        tabContainers.forEachIndexed { index, view ->
            view.setOnClickListener {
                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                navigateToTab(index)
            }
        }

        binding.btnUnlockNow.setOnClickListener {
            triggerAppLockPrompt()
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
                    if (!cfg.appLockEnabled) {
                        binding.lockOverlay.visibility = View.GONE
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
        enforceAppLockIfNeeded()
    }

    override fun onPause() {
        super.onPause()
        lastBackgroundMs = System.currentTimeMillis()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_ACTIVE_TAB, activeTabIndex)
        outState.putBoolean(STATE_UNLOCKED, isUnlockedThisSession)
    }

    private fun enforceAppLockIfNeeded() {
        if (!app.configStore.current.appLockEnabled) {
            binding.lockOverlay.visibility = View.GONE
            return
        }
        val elapsedBg = if (lastBackgroundMs > 0L) System.currentTimeMillis() - lastBackgroundMs else Long.MAX_VALUE
        if (!isUnlockedThisSession || elapsedBg > LOCK_GRACE_MS) {
            isUnlockedThisSession = false
            binding.lockOverlay.visibility = View.VISIBLE
            if (!authInProgress) {
                triggerAppLockPrompt()
            }
        }
    }

    private fun triggerAppLockPrompt() {
        if (authInProgress) return
        authInProgress = true
        AppLockHelper.authenticate(
            context = this,
            onSuccess = {
                authInProgress = false
                onUnlockSuccess()
            },
            onFallbackIntent = { intent ->
                lockCredentialLauncher.launch(intent)
            },
            onError = { err ->
                authInProgress = false
                binding.lockOverlay.visibility = View.VISIBLE
                if (err.isNotBlank()) {
                    Toast.makeText(this, err, Toast.LENGTH_SHORT).show()
                }
            }
        )
    }

    private fun onUnlockSuccess() {
        isUnlockedThisSession = true
        lastBackgroundMs = 0L
        binding.lockOverlay.visibility = View.GONE
    }

    fun markAppLockAuthenticated() {
        isUnlockedThisSession = true
        lastBackgroundMs = 0L
        binding.lockOverlay.visibility = View.GONE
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

    fun navigateToRulesApps() {
        navigateToTab(TAB_RULES)
        supportFragmentManager.executePendingTransactions()
        (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_RULES)) as? RulesFragment)?.openAppsTab()
    }

    fun requestStartVpn() {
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
        private const val STATE_UNLOCKED = "state_unlocked"
        private const val LOCK_GRACE_MS = 30_000L

        const val TAB_HOME = 0
        const val TAB_FILTERS = 1
        const val TAB_RULES = 2
        const val TAB_LOGS = 3
        const val TAB_SETTINGS = 4
    }
}
