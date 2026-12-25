package com.nullshield.dns.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.view.animation.DecelerateInterpolator
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.R
import com.nullshield.dns.databinding.ActivityMainBinding
import com.nullshield.dns.ui.theme.AppThemeCatalog
import com.nullshield.dns.ui.theme.AppThemeSpec
import com.nullshield.dns.ui.theme.ThemeStyler
import com.nullshield.dns.vpn.NullShieldVpnService
import com.nullshield.dns.vpn.RuntimeState
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val app: NullShieldApp
        get() = application as NullShieldApp

    private var activeTabIndex = TAB_HOME
    private val tabBackStack = ArrayDeque<Int>()
    private var currentTheme: AppThemeSpec = AppThemeCatalog.byId(AppThemeCatalog.DEFAULT_THEME_ID)
    private var isUnlockedThisSession = false
    private var lastBackgroundMs = 0L
    private var authInProgress = false
    private var notifPermissionAsked = false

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
            binding.tabActivity,
            binding.tabProtection,
            binding.tabSettings
        )
        tabIcons = listOf(
            binding.ivTabHome,
            binding.ivTabActivity,
            binding.ivTabProtection,
            binding.ivTabSettings
        )
        tabLabels = listOf(
            binding.tvTabHome,
            binding.tvTabActivity,
            binding.tvTabProtection,
            binding.tvTabSettings
        )

        if (savedInstanceState == null) {
            supportFragmentManager.beginTransaction()
                .add(R.id.fragmentContainer, HomeFragment(), tagForIndex(TAB_HOME))
                .commit()
        } else {
            activeTabIndex = savedInstanceState.getInt(STATE_ACTIVE_TAB, TAB_HOME).coerceIn(0, 3)
            isUnlockedThisSession = savedInstanceState.getBoolean(STATE_UNLOCKED, false)
            if (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_HOME)) == null) {
                supportFragmentManager.beginTransaction()
                    .add(R.id.fragmentContainer, HomeFragment(), tagForIndex(TAB_HOME))
                    .commit()
            }
        }

        tabContainers.forEachIndexed { index, view ->
            view.setOnClickListener {
                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                navigateToTab(index)
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (binding.lockOverlay.visibility == View.VISIBLE && binding.lockOverlay.isZoomed()) {
                    binding.lockOverlay.resetZoom(animate = true)
                    return
                }
                if (binding.zoomContainer.isZoomed()) {
                    binding.zoomContainer.resetZoom(animate = true)
                    return
                }
                if (activeTabIndex == TAB_ACTIVITY) {
                    val actFrag = supportFragmentManager.findFragmentByTag(tagForIndex(TAB_ACTIVITY)) as? ActivityHubFragment
                    if (actFrag?.handleBackPress() == true) {
                        return
                    }
                }
                while (tabBackStack.isNotEmpty()) {
                    val prevTab = tabBackStack.removeLast()
                    if (prevTab != activeTabIndex) {
                        navigateToTab(prevTab, recordHistory = false)
                        return
                    }
                }
                if (activeTabIndex != TAB_HOME) {
                    navigateToTab(TAB_HOME, recordHistory = false)
                    return
                }
                // Reached the root (Home): stay inside the app, never exit on Back.
            }
        })

        binding.btnUnlockNow.setOnClickListener {
            triggerAppLockPrompt()
        }

        currentTheme = AppThemeCatalog.resolveEffective(this, app.configStore.current)
        applyActivityTheme(currentTheme)

        binding.capsuleTabsRow.post {
            positionCapsuleIndicator(activeTabIndex, animate = false)
            updateCapsuleColors()
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.configStore.config.collect { cfg ->
                    val nextTheme = AppThemeCatalog.resolveEffective(this@MainActivity, cfg)
                    if (nextTheme.id != currentTheme.id) {
                        currentTheme = nextTheme
                        applyActivityTheme(nextTheme)
                        updateCapsuleColors()
                    }
                    if (!cfg.appLockEnabled) {
                        binding.lockOverlay.visibility = View.GONE
                    }
                }
            }
        }

        handleIncomingIntent(intent)
            handleShortcutIntent(intent)
}

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
        handleShortcutIntent(intent)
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


    private fun applyActivityTheme(theme: AppThemeSpec) {
        val dp = resources.displayMetrics.density
        binding.root.setBackgroundColor(theme.bg)
        binding.floatingCapsuleBar.background = ThemeStyler.capsuleDrawable(this, theme)

        val barLp = binding.floatingCapsuleBar.layoutParams as? FrameLayout.LayoutParams
        if (barLp != null) {
            if (theme.isEditorial) {
                barLp.setMargins(0, 0, 0, 0)
                barLp.height = (60 * dp).toInt()
                binding.floatingCapsuleBar.setPadding(0, 0, 0, 0)
                binding.floatingCapsuleBar.elevation = 0f
            } else {
                val mH = (14 * dp).toInt()
                val mB = (12 * dp).toInt()
                val pad = (5 * dp).toInt()
                barLp.setMargins(mH, 0, mH, mB)
                barLp.height = (64 * dp).toInt()
                binding.floatingCapsuleBar.setPadding(pad, pad, pad, pad)
                binding.floatingCapsuleBar.elevation = 12f * dp
            }
            binding.floatingCapsuleBar.layoutParams = barLp
            binding.capsuleTabsRow.post { positionCapsuleIndicator(activeTabIndex, animate = false) }
        }

        binding.lockOverlay.setBackgroundColor(theme.bg)
        binding.ivLockShield.clearColorFilter()
        binding.ivLockShield.setImageResource(
            if (theme.isLight) R.drawable.ic_shield_hud_light else R.drawable.ic_shield_hud_dark
        )
        ThemeStyler.styleOutlinedButton(binding.btnUnlockNow, theme, theme.textPrimary, theme.outline)

        @Suppress("DEPRECATION")
        runCatching {
            window.statusBarColor = theme.bg
            window.navigationBarColor = theme.bg
        }
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.isAppearanceLightStatusBars = theme.isLight
        controller.isAppearanceLightNavigationBars = theme.isLight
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
        if (intent == null) return
        if (intent.getBooleanExtra(EXTRA_REQUEST_VPN, false)) {
            intent.removeExtra(EXTRA_REQUEST_VPN)
            requestStartVpn()
        }
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty().trim()
            if (shared.isNotEmpty()) {
                intent.removeExtra(Intent.EXTRA_TEXT)
                navigateToSiteAnalysis(shared)
            }
        }
    }

    fun navigateToSiteAnalysis(sharedUrlOrText: String) {
        navigateToTab(TAB_ACTIVITY)
        supportFragmentManager.executePendingTransactions()
        (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_ACTIVITY)) as? ActivityHubFragment)
            ?.openSiteScan(sharedUrlOrText)
    }

    fun navigateToTab(index: Int, recordHistory: Boolean = true) {
        if (index !in 0..5) return
        if (index == activeTabIndex) {
            positionCapsuleIndicator(index, animate = false)
            return
        }
        if (binding.zoomContainer.isZoomed()) {
            binding.zoomContainer.resetZoom(animate = false)
        }
        if (recordHistory) {
            if (index == TAB_HOME) {
                tabBackStack.clear()
            } else {
                if (tabBackStack.lastOrNull() != activeTabIndex) {
                    tabBackStack.addLast(activeTabIndex)
                    while (tabBackStack.size > 20) tabBackStack.removeFirst()
                }
            }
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

    fun navigateToLogs(blockedOnly: Boolean) {
        navigateToTab(TAB_ACTIVITY)
        supportFragmentManager.executePendingTransactions()
        (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_ACTIVITY)) as? ActivityHubFragment)
            ?.openTraffic(blockedOnly)
    }

    fun navigateToRulesApps() {
        navigateToTab(TAB_PROTECTION)
        supportFragmentManager.executePendingTransactions()
        (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_PROTECTION)) as? ProtectionHubFragment)
            ?.openApps()
    }

    fun navigateToProtection(segment: Int) {
        navigateToTab(TAB_PROTECTION)
        supportFragmentManager.executePendingTransactions()
        (supportFragmentManager.findFragmentByTag(tagForIndex(TAB_PROTECTION)) as? ProtectionHubFragment)
            ?.selectSegment(segment)
    }

    private fun positionCapsuleIndicator(index: Int, animate: Boolean) {
        val rowWidth = binding.capsuleTabsRow.width
        if (rowWidth <= 0) return
        val tabWidth = rowWidth / 4f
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
        val theme = currentTheme
        val dp = resources.displayMetrics.density
        val activeColor = if (theme.isEditorial) theme.textPrimary else theme.accent
        val containerColor = theme.accentContainer
        val inactiveColor = theme.textSecondary

        val indLp = binding.capsuleIndicator.layoutParams as? FrameLayout.LayoutParams
        if (theme.isEditorial) {
            if (indLp != null) {
                indLp.height = (2.5f * dp).toInt().coerceAtLeast(2)
                indLp.gravity = Gravity.TOP or Gravity.START
                binding.capsuleIndicator.layoutParams = indLp
            }
            binding.capsuleIndicator.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                setColor(theme.textPrimary)
            }
        } else {
            if (indLp != null) {
                indLp.height = FrameLayout.LayoutParams.MATCH_PARENT
                indLp.gravity = Gravity.START
                binding.capsuleIndicator.layoutParams = indLp
            }
            binding.capsuleIndicator.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp * (theme.pillCornerDp - 3f).coerceAtLeast(4f)
                setColor(containerColor)
            }
        }

        for (i in 0..3) {
            val selected = (i == activeTabIndex)
            val tint = if (selected) activeColor else inactiveColor
            tabIcons[i].setColorFilter(tint)
            tabLabels[i].setTextColor(tint)
            tabLabels[i].alpha = if (selected) 1.0f else 0.85f
        }
    }

    private fun createFragment(index: Int): Fragment = when (index) {
        TAB_ACTIVITY -> ActivityHubFragment()
        TAB_PROTECTION -> ProtectionHubFragment()
        TAB_SETTINGS -> SettingsFragment()
        else -> HomeFragment()
    }

    private fun tagForIndex(index: Int): String = when (index) {
        TAB_ACTIVITY -> "tab_activity"
        TAB_PROTECTION -> "tab_protection"
        TAB_SETTINGS -> "tab_settings"
        else -> "tab_home"
    }

    fun requestStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            app.configStore.current.showNotificationStatus &&
            !notifPermissionAsked
        ) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionAsked = true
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
        NullShieldVpnService.start(this, isRecovery = false)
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
        const val TAB_ACTIVITY = 1
        const val TAB_PROTECTION = 2
        const val TAB_SETTINGS = 3

        // Legacy tab aliases mapped to unified v4.0 hubs
        const val TAB_LOGS = TAB_ACTIVITY
        const val TAB_SITE = TAB_ACTIVITY
        const val TAB_RULES = TAB_PROTECTION
        const val TAB_FILTERS = TAB_PROTECTION
    }

    private fun handleShortcutIntent(intent: Intent?) {
        when (intent?.action) {
            "com.nullshield.dns.SHORTCUT_PAUSE_5M" -> {
                NullShieldVpnService.pause(this, 5)
                Toast.makeText(this, "Paused for 5 minutes", Toast.LENGTH_SHORT).show()
            }
            "com.nullshield.dns.SHORTCUT_SAFE_MODE" -> {
                NullShieldVpnService.startSafeMode(this, 10)
                Toast.makeText(this, "Safe Mode ON (Light 10m)", Toast.LENGTH_SHORT).show()
            }
            "com.nullshield.dns.SHORTCUT_ANALYZER" -> {
                navigateToSiteAnalysis("")
            }
        }
    }

}
