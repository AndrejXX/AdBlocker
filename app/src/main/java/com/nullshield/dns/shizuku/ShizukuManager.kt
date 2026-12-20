package com.nullshield.dns.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.PowerManager
import android.provider.Settings
import android.service.quicksettings.TileService
import com.nullshield.dns.BuildConfig
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.RoutingMode
import com.nullshield.dns.data.VpnStatus
import com.nullshield.dns.vpn.NullShieldTileService
import com.nullshield.dns.vpn.RuntimeState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader
import java.lang.reflect.Method
import java.util.concurrent.TimeUnit

data class ShizukuStatus(
    val installed: Boolean = false,
    val binderAlive: Boolean = false,
    val permissionGranted: Boolean = false,
    val uid: Int = -1,
    val batteryWhitelisted: Boolean = false,
    val privateDnsMode: String = "",
    val privateDnsSpecifier: String = "",
    val lastError: String = ""
) {
    val isReady: Boolean
        get() = binderAlive && permissionGranted

    val privilegeLabel: String
        get() = when {
            !installed -> "Shizuku App Not Installed"
            !binderAlive -> "Shizuku Not Running"
            !permissionGranted -> "Permission Required"
            uid == 0 -> "Connected (Root)"
            uid == 2000 -> "Connected (ADB Shell)"
            else -> "Connected (UID $uid)"
        }
}

data class ShellResult(
    val exitCode: Int,
    val output: String
) {
    val isSuccess: Boolean
        get() = exitCode == 0
}

class ShizukuManager(
    private val context: Context,
    private val configStore: ConfigStore
) {
    private val _status = MutableStateFlow(ShizukuStatus())
    val status: StateFlow<ShizukuStatus> = _status.asStateFlow()

    private val execMutex = Mutex()

    @Volatile
    private var shellService: IShellService? = null

    @Volatile
    private var pendingBind: CompletableDeferred<IShellService?>? = null

    private val newProcessMethod: Method? by lazy {
        runCatching {
            Shizuku::class.java.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java
            ).apply { isAccessible = true }
        }.getOrNull()
    }

    private val userServiceArgs: Shizuku.UserServiceArgs by lazy {
        Shizuku.UserServiceArgs(ComponentName(context.packageName, ShellUserService::class.java.name))
            .tag("nullshield_shell")
            .daemon(false)
            .processNameSuffix("shizuku_shell")
            .debuggable(BuildConfig.DEBUG)
            .version(BuildConfig.VERSION_CODE)
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val stub = if (service != null && service.pingBinder()) {
                IShellService.Stub.asInterface(service)
            } else {
                null
            }
            shellService = stub
            pendingBind?.complete(stub)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            shellService = null
        }
    }

    private val binderReceivedListener = Shizuku.OnBinderReceivedListener {
        refreshStatusSync()
    }

    private val binderDeadListener = Shizuku.OnBinderDeadListener {
        shellService = null
        pendingBind?.complete(null)
        refreshStatusSync()
    }

    private val permissionResultListener = Shizuku.OnRequestPermissionResultListener { requestCode, _ ->
        if (requestCode == SHIZUKU_REQ_CODE) {
            refreshStatusSync()
        }
    }

    fun init() {
        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceivedListener)
            Shizuku.addBinderDeadListener(binderDeadListener)
            Shizuku.addRequestPermissionResultListener(permissionResultListener)
        } catch (_: Throwable) {
        }
        refreshStatusSync()
    }

    fun refreshStatusSync(): ShizukuStatus {
        val installed = isShizukuAppInstalled()
        val alive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
        val granted = if (alive) {
            runCatching {
                val preV11 = runCatching { Shizuku.isPreV11() }.getOrDefault(false)
                !preV11 && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            }.getOrElse {
                runCatching {
                    Shizuku.checkRemotePermission("moe.shizuku.permission.API_V23") == PackageManager.PERMISSION_GRANTED
                }.getOrDefault(false)
            }
        } else {
            false
        }
        val uid = if (alive) runCatching { Shizuku.getUid() }.getOrDefault(-1) else -1
        val nativeBatteryOk = isIgnoringBatteryOptimizationsNative()
        val nativeMode = readGlobalSettingNative("private_dns_mode")
        val nativeSpec = readGlobalSettingNative("private_dns_specifier")

        val next = _status.value.copy(
            installed = installed,
            binderAlive = alive,
            permissionGranted = granted,
            uid = uid,
            batteryWhitelisted = nativeBatteryOk || _status.value.batteryWhitelisted,
            privateDnsMode = nativeMode.ifBlank { _status.value.privateDnsMode },
            privateDnsSpecifier = nativeSpec.ifBlank { _status.value.privateDnsSpecifier }
        )
        _status.value = next
        return next
    }

    fun requestPermission(): Boolean {
        val st = refreshStatusSync()
        if (!st.binderAlive) return false
        if (st.permissionGranted) return true
        return try {
            val preV11 = runCatching { Shizuku.isPreV11() }.getOrDefault(false)
            if (!preV11) {
                Shizuku.requestPermission(SHIZUKU_REQ_CODE)
                true
            } else {
                false
            }
        } catch (_: Throwable) {
            false
        }
    }

    suspend fun refreshExtendedSystemState() = withContext(Dispatchers.IO) {
        val st = refreshStatusSync()
        val nativeBattery = isIgnoringBatteryOptimizationsNative()
        val nativeMode = readGlobalSettingNative("private_dns_mode")
        val nativeSpec = readGlobalSettingNative("private_dns_specifier")

        if (!st.isReady) {
            _status.value = _status.value.copy(
                batteryWhitelisted = nativeBattery,
                privateDnsMode = nativeMode,
                privateDnsSpecifier = nativeSpec,
                lastError = ""
            )
            return@withContext
        }

        val modeRes = runShell("settings get global private_dns_mode")
        val specRes = runShell("settings get global private_dns_specifier")
        val idleRes = runShell("dumpsys deviceidle whitelist")

        val mode = if (modeRes.isSuccess) cleanSettingVal(modeRes.output) else nativeMode
        val spec = if (specRes.isSuccess) cleanSettingVal(specRes.output) else nativeSpec
        val whitelisted = nativeBattery || (idleRes.isSuccess && idleRes.output.contains(context.packageName))
        val err = when {
            !modeRes.isSuccess -> modeRes.output.take(120)
            !specRes.isSuccess -> specRes.output.take(120)
            else -> ""
        }

        _status.value = _status.value.copy(
            batteryWhitelisted = whitelisted,
            privateDnsMode = mode,
            privateDnsSpecifier = spec,
            lastError = err
        )

        // Reflect active Shizuku VPN-Free mode if system Private DNS matches our configured DoT host
        val cfg = configStore.current
        if (cfg.routingMode == RoutingMode.SHIZUKU_PRIVATE_DNS &&
            RuntimeState.current.activeRoutingMode != RoutingMode.LOCAL_VPN
        ) {
            if (mode == "hostname" && spec.equals(cfg.shizukuDotHost, ignoreCase = true)) {
                RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L, RoutingMode.SHIZUKU_PRIVATE_DNS)
            } else if (RuntimeState.current.activeRoutingMode == RoutingMode.SHIZUKU_PRIVATE_DNS &&
                RuntimeState.current.vpnStatus == VpnStatus.ACTIVE
            ) {
                RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.SHIZUKU_PRIVATE_DNS)
            }
        }
    }

    /**
     * Automatically turns off Android Private DNS before local VPN starts,
     * saving the previous state so it can be cleanly restored on disconnect.
     */
    suspend fun disablePrivateDnsForVpn(): Boolean = withContext(Dispatchers.IO) {
        if (!refreshStatusSync().isReady) return@withContext false
        val modeRes = runShell("settings get global private_dns_mode")
        val specRes = runShell("settings get global private_dns_specifier")
        val currentMode = if (modeRes.isSuccess) cleanSettingVal(modeRes.output) else readGlobalSettingNative("private_dns_mode")
        val currentSpec = if (specRes.isSuccess) cleanSettingVal(specRes.output) else readGlobalSettingNative("private_dns_specifier")

        if (currentMode != "off") {
            val cfg = configStore.current
            if (cfg.savedPrivateDnsMode.isBlank()) {
                configStore.update {
                    it.copy(
                        savedPrivateDnsMode = currentMode.ifBlank { "opportunistic" },
                        savedPrivateDnsSpecifier = currentSpec
                    )
                }
            }
            val putRes = runShell("settings put global private_dns_mode off")
            if (!putRes.isSuccess) {
                _status.value = _status.value.copy(lastError = putRes.output.take(120))
            }
            RuntimeState.refreshSystemNetworkFlags(context)
            refreshExtendedSystemState()
            return@withContext putRes.isSuccess
        }
        true
    }

    /**
     * Restores Android Private DNS to whatever the user had before NullShield changed it.
     */
    suspend fun restoreSavedPrivateDns(): Boolean = withContext(Dispatchers.IO) {
        val cfg = configStore.current
        val savedMode = cfg.savedPrivateDnsMode
        if (savedMode.isBlank()) return@withContext false
        if (!refreshStatusSync().isReady) return@withContext false

        val safeMode = when (savedMode) {
            "off", "opportunistic", "hostname" -> savedMode
            else -> "opportunistic"
        }
        val savedSpec = sanitizeHostname(cfg.savedPrivateDnsSpecifier)
        if (safeMode == "hostname" && savedSpec.isNotBlank()) {
            runShell("settings put global private_dns_specifier $savedSpec")
        }
        val res = runShell("settings put global private_dns_mode $safeMode")
        configStore.update {
            it.copy(savedPrivateDnsMode = "", savedPrivateDnsSpecifier = "")
        }
        RuntimeState.refreshSystemNetworkFlags(context)
        refreshExtendedSystemState()
        res.isSuccess
    }

    /**
     * Enables VPN-Free Adblocking via Shizuku by setting Android Private DNS to a filtering DoT hostname.
     */
    suspend fun enableVpnFreePrivateDns(dotHostname: String): Boolean = withContext(Dispatchers.IO) {
        val host = sanitizeHostname(dotHostname)
        if (host.isBlank() || !refreshStatusSync().isReady) {
            _status.value = _status.value.copy(lastError = "Invalid hostname or Shizuku not ready")
            return@withContext false
        }

        val modeRes = runShell("settings get global private_dns_mode")
        val specRes = runShell("settings get global private_dns_specifier")
        val currentMode = if (modeRes.isSuccess) cleanSettingVal(modeRes.output) else readGlobalSettingNative("private_dns_mode")
        val currentSpec = if (specRes.isSuccess) cleanSettingVal(specRes.output) else readGlobalSettingNative("private_dns_specifier")

        if (configStore.current.savedPrivateDnsMode.isBlank() &&
            !(currentMode == "hostname" && currentSpec.equals(host, ignoreCase = true))
        ) {
            configStore.update {
                it.copy(
                    savedPrivateDnsMode = currentMode.ifBlank { "opportunistic" },
                    savedPrivateDnsSpecifier = currentSpec
                )
            }
        }

        val r1 = runShell("settings put global private_dns_specifier $host")
        val r2 = runShell("settings put global private_dns_mode hostname")
        val ok = r1.isSuccess && r2.isSuccess
        if (ok) {
            _status.value = _status.value.copy(lastError = "")
            RuntimeState.setVpnStatus(VpnStatus.ACTIVE, 0L, RoutingMode.SHIZUKU_PRIVATE_DNS)
        } else {
            val err = (r1.output.takeIf { !r1.isSuccess } ?: r2.output).ifBlank { "Failed to update Private DNS" }
            _status.value = _status.value.copy(lastError = err.take(120))
        }
        RuntimeState.refreshSystemNetworkFlags(context)
        refreshExtendedSystemState()
        requestTileRefresh()
        ok
    }

    /**
     * Disables VPN-Free Adblocking and restores previous Private DNS state (or opportunistic).
     */
    suspend fun disableVpnFreePrivateDns(): Boolean = withContext(Dispatchers.IO) {
        if (!refreshStatusSync().isReady) {
            RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
            requestTileRefresh()
            return@withContext false
        }
        val restored = restoreSavedPrivateDns()
        if (!restored) {
            runShell("settings put global private_dns_mode opportunistic")
        }
        RuntimeState.setVpnStatus(VpnStatus.INACTIVE, 0L, RoutingMode.LOCAL_VPN)
        RuntimeState.refreshSystemNetworkFlags(context)
        refreshExtendedSystemState()
        requestTileRefresh()
        true
    }

    /**
     * Adds NullShield to Android's system Doze / battery optimization whitelist via Shizuku.
     */
    suspend fun whitelistBatteryOptimization(): Boolean = withContext(Dispatchers.IO) {
        if (!refreshStatusSync().isReady) return@withContext false
        val pkg = context.packageName
        val r1 = runShell("dumpsys deviceidle whitelist +$pkg")
        runShell("cmd appops set $pkg RUN_IN_BACKGROUND allow")
        runShell("cmd appops set $pkg RUN_ANY_IN_BACKGROUND allow")
        refreshExtendedSystemState()
        val ok = r1.isSuccess || isIgnoringBatteryOptimizationsNative() || _status.value.batteryWhitelisted
        if (!ok) {
            _status.value = _status.value.copy(lastError = r1.output.take(120))
        }
        ok
    }

    suspend fun runShell(command: String): ShellResult = execMutex.withLock {
        val st = refreshStatusSync()
        if (!st.isReady) {
            return@withLock ShellResult(-1, "Shizuku not ready")
        }

        // Primary fast path: direct Shizuku.newProcess (works reliably on HyperOS & Android 15+)
        val direct = execViaNewProcess(command)
        if (direct != null) {
            return@withLock direct
        }

        // Fallback path: Shizuku UserService
        val svc = ensureServiceBoundLocked() ?: return@withLock ShellResult(-1, "Failed to bind Shizuku UserService")
        return@withLock try {
            val raw = svc.exec(command) ?: "EXIT:1\nnull response"
            val firstNl = raw.indexOf('\n')
            val header = if (firstNl >= 0) raw.substring(0, firstNl) else raw
            val body = if (firstNl >= 0) raw.substring(firstNl + 1) else ""
            val code = header.removePrefix("EXIT:").trim().toIntOrNull() ?: 1
            ShellResult(code, body)
        } catch (e: Exception) {
            shellService = null
            ShellResult(-1, e.message ?: "Binder error")
        }
    }

    private fun execViaNewProcess(command: String): ShellResult? {
        val method = newProcessMethod ?: return null
        var proc: Process? = null
        return try {
            val wrapped = "$command 2>&1"
            proc = method.invoke(null, arrayOf("sh", "-c", wrapped), null, null) as? Process ?: return null

            val sb = StringBuilder()
            BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    if (sb.length < 16384) {
                        sb.append(line).append('\n')
                    }
                    line = reader.readLine()
                }
            }

            val finished = proc.waitFor(5, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroy()
                return ShellResult(124, "Command timed out")
            }
            ShellResult(proc.exitValue(), sb.toString().trim())
        } catch (_: Throwable) {
            null
        } finally {
            try {
                proc?.destroy()
            } catch (_: Throwable) {
            }
        }
    }

    private suspend fun ensureServiceBoundLocked(): IShellService? {
        val current = shellService
        if (current != null && current.asBinder().pingBinder()) {
            return current
        }
        val deferred = CompletableDeferred<IShellService?>()
        pendingBind = deferred
        try {
            Shizuku.bindUserService(userServiceArgs, serviceConnection)
        } catch (_: Throwable) {
            pendingBind = null
            return null
        }
        val bound = withTimeoutOrNull(6000L) { deferred.await() }
        pendingBind = null
        return bound
    }

    private fun isIgnoringBatteryOptimizationsNative(): Boolean {
        return try {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
            pm.isIgnoringBatteryOptimizations(context.packageName)
        } catch (_: Exception) {
            false
        }
    }

    private fun readGlobalSettingNative(key: String): String {
        return try {
            cleanSettingVal(Settings.Global.getString(context.contentResolver, key).orEmpty())
        } catch (_: Exception) {
            ""
        }
    }

    private fun requestTileRefresh() {
        try {
            TileService.requestListeningState(context, ComponentName(context, NullShieldTileService::class.java))
        } catch (_: Exception) {
        }
    }

    private fun isShizukuAppInstalled(): Boolean {
        return try {
            context.packageManager.getPackageInfo("moe.shizuku.privileged.api", 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun cleanSettingVal(raw: String): String {
        val s = raw.trim()
        return if (s.equals("null", ignoreCase = true)) "" else s
    }

    companion object {
        private const val SHIZUKU_REQ_CODE = 4201

        fun sanitizeHostname(raw: String): String {
            val s = raw.trim().lowercase()
            if (s.length !in 3..253 || !s.contains('.')) return ""
            for (c in s) {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '.' || c == '-'
                if (!ok) return ""
            }
            return s
        }
    }
}
