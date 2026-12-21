package com.nullshield.dns.sync

import android.content.Context
import com.nullshield.dns.BuildConfig
import com.nullshield.dns.data.BlocklistSource
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.DefaultSources
import com.nullshield.dns.data.SourceHealthResult
import com.nullshield.dns.data.SyncUiState
import com.nullshield.dns.engine.CompiledDatabase
import com.nullshield.dns.engine.DnsCache
import com.nullshield.dns.engine.CompactHashSet64
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.engine.SourceBloomFilter
import com.nullshield.dns.engine.MutableLongHashSet
import com.nullshield.dns.engine.PrimitiveLongList
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

class ListSyncManager(
    private val context: Context,
    private val configStore: ConfigStore,
    private val domainEngine: DomainEngine,
    private val dnsCache: DnsCache
) {
    private val syncMutex = Mutex()
    private val listsDir = File(context.filesDir, "lists").apply { mkdirs() }
    private val activeSignatureFile = File(context.filesDir, "active_lists.sig")

    private val _syncState = MutableStateFlow(SyncUiState())
    val syncState: StateFlow<SyncUiState> = _syncState.asStateFlow()

    suspend fun checkSourcesHealth(): List<SourceHealthResult> = withContext(Dispatchers.IO) {
        val enabled = configStore.current.sources.filter { it.enabled }
        enabled.map { src -> probeSourceUrl(src) }
    }

    private fun probeSourceUrl(source: BlocklistSource): SourceHealthResult {
        val startNs = System.nanoTime()
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(source.url).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = true
                connectTimeout = 8000
                readTimeout = 8000
                requestMethod = "HEAD"
                setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
            }
            var code = conn.responseCode
            if (code == 405 || code == 403 || code == 400) {
                conn.disconnect()
                conn = (URL(source.url).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = true
                    connectTimeout = 8000
                    readTimeout = 8000
                    requestMethod = "GET"
                    setRequestProperty("Range", "bytes=0-1023")
                    setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
                }
                code = conn.responseCode
            }
            val ms = (System.nanoTime() - startNs) / 1_000_000L
            val ok = code in 200..399
            val speedLabel = when {
                !ok -> "HTTP $code"
                ms > 2500L -> "OK (Slow: ${ms} ms)"
                else -> "OK (${ms} ms)"
            }
            SourceHealthResult(source.name, source.url, ok, code, ms, speedLabel)
        } catch (e: Exception) {
            val ms = (System.nanoTime() - startNs) / 1_000_000L
            SourceHealthResult(source.name, source.url, false, -1, ms, e.message ?: "Unreachable")
        } finally {
            conn?.disconnect()
        }
    }

    private val lightSyncMutex = Mutex()

    /**
     * Downloads and compiles HaGeZi Multi Light into the dedicated light_blocklist.nsdb
     * used exclusively by apps set to AppDnsPolicy.LIGHT.
     */
    fun rebuildSourceBloomsFromCache() {
        val enabled = configStore.current.sources.filter { it.enabled }
        val blooms = ArrayList<SourceBloomFilter>(enabled.size)
        for (src in enabled) {
            val f = sourceFile(src.id)
            if (!f.exists() || f.length() <= 0L) continue
            val bf = SourceBloomFilter(src.id)
            runCatching {
                f.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line ->
                        val parsed = ListParser.parseLine(line)
                        if (parsed != null && (parsed.kind == ListParser.RuleKind.EXACT_BLOCK || parsed.kind == ListParser.RuleKind.WILDCARD_BLOCK)) {
                            bf.addHash(CompactHashSet64.hashDomain(parsed.domain))
                        }
                    }
                }
            }
            blooms.add(bf)
        }
        if (blooms.isNotEmpty()) domainEngine.setSourceBloomFilters(blooms)
    }

    suspend fun syncLightDatabase(forceDownload: Boolean = false): Boolean = withContext(Dispatchers.IO) {
        if (!lightSyncMutex.tryLock()) return@withContext false
        try {
            val lightSource = configStore.current.sources.firstOrNull { it.id == DefaultSources.ID_HAGEZI_LIGHT }
                ?: DefaultSources.createDefaultList().first { it.id == DefaultSources.ID_HAGEZI_LIGHT }

            val cachedFile = sourceFile(lightSource.id)
            val needDownload = forceDownload || !cachedFile.exists() || cachedFile.length() == 0L
            if (needDownload) {
                val outcome = downloadSource(lightSource)
                if (!outcome.usable && (!cachedFile.exists() || cachedFile.length() == 0L)) {
                    return@withContext false
                }
                configStore.update { cfg ->
                    cfg.copy(sources = cfg.sources.map { if (it.id == lightSource.id) outcome.updatedSource else it })
                }
            }

            if (!cachedFile.exists() || cachedFile.length() == 0L) return@withContext false

            val exactBuf = PrimitiveLongList(16384)
            val wildcardBuf = PrimitiveLongList(65536)
            val exceptionBuf = PrimitiveLongList(1024)
            val seenBlocks = MutableLongHashSet(131072)

            ListParser.parseIntoBuffersWithOverlap(cachedFile, exactBuf, wildcardBuf, exceptionBuf, seenBlocks)
            val compiled = CompiledDatabase(
                exactBlocked = exactBuf.toCompactSet(),
                wildcardBlocked = wildcardBuf.toCompactSet(),
                wildcardExceptions = exceptionBuf.toCompactSet()
            )
            if (compiled.totalBlockedRules == 0) return@withContext false

            val ok = domainEngine.saveAndSwapLightAtomically(compiled)
            if (ok) {
                dnsCache.clear()
                configStore.update { it.copy(lightCompiledRuleCount = compiled.totalBlockedRules) }
            }
            ok
        } catch (_: Exception) {
            false
        } finally {
            lightSyncMutex.unlock()
        }
    }

    suspend fun syncAll(forceRecompile: Boolean = false): Boolean = withContext(Dispatchers.IO) {
        if (!syncMutex.tryLock()) return@withContext false
        try {
            val cfg = configStore.current
            val enabledSources = cfg.sources.filter { it.enabled }

            if (enabledSources.isEmpty()) {
                domainEngine.saveAndSwapAtomically(CompiledDatabase.EMPTY)
                dnsCache.clear()
                activeSignatureFile.writeText("", Charsets.UTF_8)
                configStore.update {
                    it.copy(lastGlobalSyncMs = System.currentTimeMillis(), compiledRuleCount = 0)
                }
                _syncState.value = SyncUiState(
                    isSyncing = false,
                    lastResultMessage = "No lists enabled (0 rules)"
                )
                return@withContext true
            }

            _syncState.value = SyncUiState(
                isSyncing = true,
                progressText = "Checking ${enabledSources.size} blocklist sources…"
            )

            var anyDownloadedNew = false
            var anySucceeded = false
            var errorCount = 0
            val updatedMap = HashMap<String, BlocklistSource>()

            enabledSources.forEachIndexed { idx, source ->
                _syncState.value = SyncUiState(
                    isSyncing = true,
                    progressText = "Syncing (${idx + 1}/${enabledSources.size}): ${source.name}"
                )
                val outcome = downloadSource(source)
                updatedMap[source.id] = outcome.updatedSource
                if (outcome.changed) anyDownloadedNew = true
                if (outcome.usable) anySucceeded = true else errorCount++
            }

            configStore.update { currentCfg ->
                val merged = currentCfg.sources.map { s -> updatedMap[s.id] ?: s }
                currentCfg.copy(sources = merged)
            }

            val currentSig = enabledSources.joinToString("|") { it.id }
            val previousSig = if (activeSignatureFile.exists()) activeSignatureFile.readText(Charsets.UTF_8) else ""
            val selectionChanged = currentSig != previousSig
            val dbExists = domainEngine.hasCompiledDatabaseOnDisk()

            if (!anyDownloadedNew && !selectionChanged && !forceRecompile && dbExists) {
                val now = System.currentTimeMillis()
                configStore.update { it.copy(lastGlobalSyncMs = now) }
                _syncState.value = SyncUiState(
                    isSyncing = false,
                    lastResultMessage = "All lists up to date (304 Not Modified)"
                )
                return@withContext true
            }

            if (!anySucceeded) {
                _syncState.value = SyncUiState(
                    isSyncing = false,
                    lastError = "Sync failed — previous database retained"
                )
                return@withContext false
            }

            _syncState.value = SyncUiState(
                isSyncing = true,
                progressText = "Compiling domain hash index…"
            )

            val exactBuf = PrimitiveLongList(65536)
            val wildcardBuf = PrimitiveLongList(131072)
            val exceptionBuf = PrimitiveLongList(2048)
            val seenBlocks = MutableLongHashSet(262144)
            val overlapMap = HashMap<String, SourceOverlapStats>()
            val sourceBlooms = ArrayList<SourceBloomFilter>(enabledSources.size)

            for (source in enabledSources) {
                val cachedFile = sourceFile(source.id)
                if (cachedFile.exists() && cachedFile.length() > 0L) {
                    val bloom = SourceBloomFilter(source.id)
                    val stats = ListParser.parseIntoBuffersWithOverlap(
                        cachedFile, exactBuf, wildcardBuf, exceptionBuf, seenBlocks
                    ) { hash -> bloom.addHash(hash) }
                    overlapMap[source.id] = stats
                    sourceBlooms.add(bloom)
                }
            }

            val compiledDb = CompiledDatabase(
                exactBlocked = exactBuf.toCompactSet(),
                wildcardBlocked = wildcardBuf.toCompactSet(),
                wildcardExceptions = exceptionBuf.toCompactSet()
            )

            if (compiledDb.totalBlockedRules == 0) {
                _syncState.value = SyncUiState(
                    isSyncing = false,
                    lastError = "Compiled database empty — rolled back to previous version"
                )
                return@withContext false
            }

            val swapped = domainEngine.saveAndSwapAtomically(compiledDb)
            if (swapped) domainEngine.setSourceBloomFilters(sourceBlooms)
            if (!swapped) {
                _syncState.value = SyncUiState(
                    isSyncing = false,
                    lastError = "Atomic write failed — previous database retained"
                )
                return@withContext false
            }

            dnsCache.clear()
            activeSignatureFile.writeText(currentSig, Charsets.UTF_8)

            val now = System.currentTimeMillis()
            val totalRules = compiledDb.totalBlockedRules
            configStore.update { cfgNow ->
                val updatedSources = cfgNow.sources.map { s ->
                    val ov = overlapMap[s.id]
                    if (ov != null) {
                        s.copy(
                            domainCount = ov.totalParsed,
                            uniqueAddedCount = ov.uniqueAdded,
                            duplicateCount = ov.duplicateCount
                        )
                    } else if (!s.enabled) {
                        s.copy(uniqueAddedCount = 0, duplicateCount = 0)
                    } else {
                        s
                    }
                }
                cfgNow.copy(
                    sources = updatedSources,
                    lastGlobalSyncMs = now,
                    compiledRuleCount = totalRules
                )
            }

            val statusMsg = if (errorCount > 0) {
                "Synced $totalRules domains ($errorCount source fallback)"
            } else {
                "Synced $totalRules domains"
            }

            if (configStore.current.lightPackages.isNotEmpty() || domainEngine.hasLightDatabaseOnDisk()) {
                syncLightDatabase(forceDownload = true)
            }

            _syncState.value = SyncUiState(
                isSyncing = false,
                lastResultMessage = statusMsg
            )
            true
        } catch (e: Exception) {
            _syncState.value = SyncUiState(
                isSyncing = false,
                lastError = "Sync error: ${e.message ?: "unknown"} (rolled back)"
            )
            false
        } finally {
            syncMutex.unlock()
        }
    }

    private data class DownloadOutcome(
        val updatedSource: BlocklistSource,
        val changed: Boolean,
        val usable: Boolean
    )

    fun importLocalBlocklistFile(displayName: String, content: String): BlocklistSource? {
        val localId = "local_" + java.util.UUID.randomUUID().toString().take(8)
        val outFile = sourceFile(localId)
        outFile.parentFile?.mkdirs()
        outFile.writeText(content, Charsets.UTF_8)
        val stats = ListParser.validateDownloadedFile(outFile)
        if (stats.validDomains <= 0) {
            outFile.delete()
            return null
        }
        return configStore.addLocalSource(displayName, localId, stats.validDomains)
    }

    private fun downloadSource(source: BlocklistSource): DownloadOutcome {
        if (source.url.startsWith("local://")) {
            val cached = sourceFile(source.id)
            return if (cached.exists() && cached.length() > 0L) {
                val stats = ListParser.validateDownloadedFile(cached)
                DownloadOutcome(
                    updatedSource = source.copy(lastSyncMs = System.currentTimeMillis(), domainCount = stats.validDomains, lastError = null),
                    changed = false,
                    usable = true
                )
            } else {
                DownloadOutcome(
                    updatedSource = source.copy(lastError = "Local file missing"),
                    changed = false,
                    usable = false
                )
            }
        }
        val targetFile = sourceFile(source.id)
        val tmpFile = File(listsDir, "${source.id}.list.tmp")
        var conn: HttpURLConnection? = null

        return try {
            val url = URL(source.url)
            conn = (url.openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = true
                connectTimeout = 15000
                readTimeout = 30000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
                setRequestProperty("Accept", "text/plain, */*")
                if (targetFile.exists() && targetFile.length() > 0L) {
                    if (!source.etag.isNullOrBlank()) {
                        setRequestProperty("If-None-Match", source.etag)
                    }
                    if (!source.lastModified.isNullOrBlank()) {
                        setRequestProperty("If-Modified-Since", source.lastModified)
                    }
                }
            }

            val code = conn.responseCode
            val now = System.currentTimeMillis()

            if (code == HttpURLConnection.HTTP_NOT_MODIFIED && targetFile.exists() && targetFile.length() > 0L) {
                return DownloadOutcome(
                    updatedSource = source.copy(lastSyncMs = now, lastError = null),
                    changed = false,
                    usable = true
                )
            }

            if (code != HttpURLConnection.HTTP_OK) {
                val hasFallback = targetFile.exists() && targetFile.length() > 0L
                return DownloadOutcome(
                    updatedSource = source.copy(lastError = "HTTP $code"),
                    changed = false,
                    usable = hasFallback
                )
            }

            val contentType = conn.contentType?.lowercase() ?: ""
            if (contentType.contains("text/html")) {
                val hasFallback = targetFile.exists() && targetFile.length() > 0L
                return DownloadOutcome(
                    updatedSource = source.copy(lastError = "Rejected HTML/captive portal"),
                    changed = false,
                    usable = hasFallback
                )
            }

            var totalBytes = 0L
            val maxBytes = 45L * 1024L * 1024L
            BufferedInputStream(conn.inputStream, 32768).use { input ->
                FileOutputStream(tmpFile).use { output ->
                    val buf = ByteArray(16384)
                    var read = input.read(buf)
                    while (read != -1) {
                        totalBytes += read
                        if (totalBytes > maxBytes) {
                            throw IllegalStateException("File exceeds 45 MB limit")
                        }
                        output.write(buf, 0, read)
                        read = input.read(buf)
                    }
                }
            }

            val validation = ListParser.validateDownloadedFile(tmpFile)
            if (validation.isHtmlOrInvalid || validation.validDomains == 0) {
                tmpFile.delete()
                val hasFallback = targetFile.exists() && targetFile.length() > 0L
                return DownloadOutcome(
                    updatedSource = source.copy(lastError = "Invalid/empty list (rolled back)"),
                    changed = false,
                    usable = hasFallback
                )
            }

            if (!tmpFile.renameTo(targetFile)) {
                tmpFile.copyTo(targetFile, overwrite = true)
                tmpFile.delete()
            }

            val newEtag = conn.getHeaderField("ETag")
            val newLastMod = conn.getHeaderField("Last-Modified")

            DownloadOutcome(
                updatedSource = source.copy(
                    etag = newEtag ?: source.etag,
                    lastModified = newLastMod ?: source.lastModified,
                    lastSyncMs = now,
                    domainCount = validation.validDomains,
                    lastError = null
                ),
                changed = true,
                usable = true
            )
        } catch (e: Exception) {
            tmpFile.delete()
            val hasFallback = targetFile.exists() && targetFile.length() > 0L
            DownloadOutcome(
                updatedSource = source.copy(lastError = e.message ?: "Network error"),
                changed = false,
                usable = hasFallback
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun sourceFile(id: String): File = File(listsDir, "$id.list")
}
