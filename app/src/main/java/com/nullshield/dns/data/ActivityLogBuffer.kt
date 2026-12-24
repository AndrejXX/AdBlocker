package com.nullshield.dns.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.TextStyle
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class ActivityLogBuffer(
    private val context: Context,
    initialCapacity: Int = 500
) {
    private data class DailyTotals(
        var blocked: Long = 0L,
        var total: Long = 0L
    )

    private val lock = Any()
    private val statsFile = File(context.filesDir, "nullshield_stats.json")
    private var capacity: Int = initialCapacity.coerceIn(200, 5000)
    private var ring = arrayOfNulls<DnsLogEntry>(capacity)
    private var head = 0
    private var size = 0
    private val idGen = AtomicLong(1L)

    private val diskWriter = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NullShield-Stats-IO").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY
        }
    }

    private var currentDay = LocalDate.now().toString()
    private var nextDayStartMs = 0L
    private var cachedHour = 0
    private var nextHourStartMs = 0L

    private var blockedToday = 0L
    private var totalQueriesToday = 0L
    private var cacheHitsToday = 0L
    private var cacheLookupsToday = 0L
    private var lastLatencyMs = 0L

    private val hourlyBlocked = LongArray(24)
    private val hourlyAllowed = LongArray(24)
    private val dailyHistory = LinkedHashMap<String, DailyTotals>()
    private val domainBlockCounts = HashMap<String, Long>()
    private val appBlockCounts = HashMap<String, Long>()
    private val appLabels = HashMap<String, String>()
    private val seenDomains = LinkedHashSet<String>(1024)
    private val seenDomains30d = LinkedHashMap<String, Long>(2048)
    private var screenOffBlockedToday = 0L
    private var newDomainsToday = 0
    private val appScreenOffBlockCounts = HashMap<String, Long>()
    private val safeModePassed = LinkedHashSet<String>(64)
    private val latencyRing = ArrayDeque<Long>(52)

    private val appRecentBlockedTimestamps = HashMap<String, ArrayDeque<Long>>()
    private val dismissedStormApps = HashMap<String, Long>()
    private var activeStormAlert: RetryStormAlert? = null

    private val todayBlockedRing = ArrayDeque<DnsLogEntry>()

    private val _entries = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val entries: StateFlow<List<DnsLogEntry>> = _entries.asStateFlow()

    private val _todayBlockedEntries = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val todayBlockedEntries: StateFlow<List<DnsLogEntry>> = _todayBlockedEntries.asStateFlow()

    private val _stats = MutableStateFlow(StatsSnapshot())
    val stats: StateFlow<StatsSnapshot> = _stats.asStateFlow()

    @Volatile
    private var lastEmitMs = 0L

    @Volatile
    private var lastPersistMs = 0L

    init {
        refreshTimeCacheLocked()
        loadStatsFromDisk()
    }

    fun record(
        domain: String,
        queryType: String,
        action: DnsAction,
        reason: DnsReason,
        latencyMs: Long,
        fromCache: Boolean,
        appPackage: String = "",
        appLabel: String = "",
        isScreenOff: Boolean = false,
        isWatchlisted: Boolean = false
    ) {
        val nowMs = System.currentTimeMillis()
        var snapshotList: List<DnsLogEntry>? = null
        var todayBlockedSnap: List<DnsLogEntry>? = null
        var statsSnap: StatsSnapshot? = null
        var jsonToPersist: String? = null

        synchronized(lock) {
            val normDomain = domain.trimEnd('.').lowercase(Locale.ROOT)
            val cutoff30d = nowMs - 30L * 86_400_000L
            val prev30 = seenDomains30d[normDomain]
            val isFirstIn30d = normDomain.isNotEmpty() && (prev30 == null || prev30 < cutoff30d)
            if (normDomain.isNotEmpty()) {
                seenDomains30d[normDomain] = nowMs
                if (seenDomains30d.size > 6000) {
                    val keysToDrop = seenDomains30d.keys.take(500)
                    for (k in keysToDrop) seenDomains30d.remove(k)
                }
            }
            val isFirstSeen = if (normDomain.isNotEmpty() && !seenDomains.contains(normDomain)) {
                if (seenDomains.size >= MAX_SEEN_DOMAINS) {
                    val iter = seenDomains.iterator()
                    repeat(500) { if (iter.hasNext()) { iter.next(); iter.remove() } }
                }
                seenDomains.add(normDomain)
                newDomainsToday++
                true
            } else {
                false
            }

            val entry = DnsLogEntry(
                id = idGen.getAndIncrement(),
                timestampMs = nowMs,
                domain = domain,
                queryType = queryType,
                action = action,
                reason = reason,
                latencyMs = latencyMs,
                appPackage = appPackage,
                appLabel = appLabel,
                isFirstSeen = isFirstSeen,
                isFirstIn30d = isFirstIn30d,
                isScreenOff = isScreenOff,
                isWatchlisted = isWatchlisted
            )
            if (nowMs >= nextDayStartMs) {
                val today = LocalDate.now().toString()
                if (today != currentDay) {
                    rolloverDayLocked(today)
                }
                refreshTimeCacheLocked()
            } else if (nowMs >= nextHourStartMs) {
                refreshTimeCacheLocked()
            }

            ring[head] = entry
            head = (head + 1) % capacity
            if (size < capacity) size++

            val hour = cachedHour
            totalQueriesToday++
            val dayEntry = dailyHistory.getOrPut(currentDay) { DailyTotals() }
            dayEntry.total = totalQueriesToday

            if (action == DnsAction.BLOCKED) {
                if (todayBlockedRing.size >= 5000) todayBlockedRing.removeFirst()
                todayBlockedRing.addLast(entry)
                blockedToday++
                dayEntry.blocked = blockedToday
                hourlyBlocked[hour]++

                val domCount = (domainBlockCounts[domain] ?: 0L) + 1L
                domainBlockCounts[domain] = domCount
                if (domainBlockCounts.size > 400) {
                    trimMapLocked(domainBlockCounts, 150)
                }

                if (isScreenOff) { screenOffBlockedToday++ }
                if (appPackage.isNotBlank()) {
                    appBlockCounts[appPackage] = (appBlockCounts[appPackage] ?: 0L) + 1L
                    if (isScreenOff) { appScreenOffBlockCounts[appPackage] = (appScreenOffBlockCounts[appPackage] ?: 0L) + 1L }
                    if (appLabel.isNotBlank()) appLabels[appPackage] = appLabel
                    trackRetryStormLocked(appPackage, appLabel.ifBlank { appPackage }, nowMs)
                }
            } else {
                hourlyAllowed[hour]++
                cacheLookupsToday++
                if (fromCache) cacheHitsToday++
                if (latencyMs > 0) {
                    lastLatencyMs = latencyMs
                    if (!fromCache) {
                        if (latencyRing.size >= 50) latencyRing.removeFirst()
                        latencyRing.addLast(latencyMs)
                    }
                }
            }

            if (nowMs - lastEmitMs >= 180L || size <= 20) {
                lastEmitMs = nowMs
                pruneStormAlertLocked(nowMs)
                val ordered = buildOrderedListLocked()
                snapshotList = ordered
                todayBlockedSnap = buildTodayBlockedLocked()
                statsSnap = buildStatsLocked(ordered)
            }

            if (nowMs - lastPersistMs >= 30_000L) {
                lastPersistMs = nowMs
                jsonToPersist = serializeStatsLocked().toString()
            }
        }

        if (snapshotList != null) _entries.value = snapshotList!!
        if (todayBlockedSnap != null) _todayBlockedEntries.value = todayBlockedSnap!!
        if (statsSnap != null) _stats.value = statsSnap!!
        if (jsonToPersist != null) {
            val payload = jsonToPersist!!
            diskWriter.execute { writeStatsPayload(payload) }
        }
    }

    fun reclassifyDomain(
        rawDomain: String,
        newAction: DnsAction,
        newReason: DnsReason,
        includeSubdomains: Boolean = false
    ) {
        val target = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (target.isEmpty()) return
        val suffix = ".$target"
        var updatedTodayBlocked: List<DnsLogEntry>? = null
        val updatedList: List<DnsLogEntry>? = synchronized(lock) {
            var changed = false
            for (i in 0 until capacity) {
                val e = ring[i] ?: continue
                val d = e.domain.trimEnd('.').lowercase(Locale.ROOT)
                val matches = d == target || (includeSubdomains && d.endsWith(suffix))
                if (matches && (e.action != newAction || e.reason != newReason)) {
                    ring[i] = e.copy(action = newAction, reason = newReason)
                    changed = true
                }
            }
            var tbChanged = false
            val rebuilt = ArrayDeque<DnsLogEntry>(todayBlockedRing.size)
            for (e in todayBlockedRing) {
                val d = e.domain.trimEnd('.').lowercase(Locale.ROOT)
                val matches = d == target || (includeSubdomains && d.endsWith(suffix))
                if (matches) {
                    tbChanged = true
                    if (newAction == DnsAction.BLOCKED) {
                        rebuilt.addLast(e.copy(action = newAction, reason = newReason))
                    }
                } else {
                    rebuilt.addLast(e)
                }
            }
            if (tbChanged) {
                todayBlockedRing.clear()
                todayBlockedRing.addAll(rebuilt)
                updatedTodayBlocked = buildTodayBlockedLocked()
            }
            if (changed) buildOrderedListLocked() else null
        }
        if (updatedList != null) {
            _entries.value = updatedList
        }
        if (updatedTodayBlocked != null) {
            _todayBlockedEntries.value = updatedTodayBlocked!!
        }
    }

    fun getCapacity(): Int = synchronized(lock) { capacity }

    fun setCapacity(newCapacity: Int) {
        val target = newCapacity.coerceIn(200, 5000)
        val list: List<DnsLogEntry>
        synchronized(lock) {
            if (target == capacity) return
            val ordered = buildOrderedListLocked()
            val keep = ordered.take(target).reversed()
            capacity = target
            ring = arrayOfNulls(capacity)
            head = 0
            size = 0
            for (item in keep) {
                ring[head] = item
                head = (head + 1) % capacity
                size++
            }
            list = buildOrderedListLocked()
        }
        _entries.value = list
    }

    fun recordSafeModePassed(domain: String) {
        val d = domain.trimEnd('.').lowercase(Locale.ROOT)
        if (d.isEmpty()) return
        synchronized(lock) {
            if (safeModePassed.size > 80) {
                val it = safeModePassed.iterator()
                if (it.hasNext()) { it.next(); it.remove() }
            }
            safeModePassed.add(d)
        }
    }

    fun clearSafeModePassed() {
        synchronized(lock) { safeModePassed.clear() }
        forceRefreshFlows()
    }

    fun getRecentBlockedSince(windowMs: Long = 300_000L): List<DnsLogEntry> {
        val cutoff = System.currentTimeMillis() - windowMs
        return synchronized(lock) {
            buildOrderedListLocked().filter { it.action == DnsAction.BLOCKED && it.timestampMs >= cutoff }
        }
    }

    fun getAppInspectorStats(packageName: String, fallbackLabel: String): AppInspectorStats {
        return synchronized(lock) {
            val ordered = buildOrderedListLocked()
            var allowed = 0L
            var blockedInLog = 0L
            val domCounts = HashMap<String, Int>()
            var resolvedLabel = appLabels[packageName] ?: fallbackLabel
            for (e in ordered) {
                if (e.appPackage != packageName) continue
                if (e.appLabel.isNotBlank()) resolvedLabel = e.appLabel
                if (e.action == DnsAction.BLOCKED) {
                    blockedInLog++
                    domCounts[e.domain] = (domCounts[e.domain] ?: 0) + 1
                } else {
                    allowed++
                }
            }
            val totalBlocked = maxOf(appBlockCounts[packageName] ?: 0L, blockedInLog)
            val screenOffBlk = appScreenOffBlockCounts[packageName] ?: 0L
            val topDoms = domCounts.entries.sortedByDescending { it.value }.take(5).map { it.key to it.value }
            AppInspectorStats(
                packageName = packageName,
                appLabel = resolvedLabel.ifBlank { packageName },
                blockedCount = totalBlocked,
                allowedCount = allowed,
                screenOffBlockedCount = screenOffBlk,
                topBlockedDomains = topDoms
            )
        }
    }

    fun dismissRetryStormAlert(appPackage: String) {
        synchronized(lock) {
            dismissedStormApps[appPackage] = System.currentTimeMillis() + 30 * 60_000L
            if (activeStormAlert?.appPackage == appPackage) {
                activeStormAlert = null
            }
        }
        forceRefreshFlows()
    }

    fun forceRefreshFlows() {
        val list: List<DnsLogEntry>
        val tbList: List<DnsLogEntry>
        val st: StatsSnapshot
        synchronized(lock) {
            val nowMs = System.currentTimeMillis()
            if (nowMs >= nextDayStartMs) {
                val today = LocalDate.now().toString()
                if (today != currentDay) rolloverDayLocked(today)
                refreshTimeCacheLocked()
            }
            pruneStormAlertLocked(nowMs)
            list = buildOrderedListLocked()
            tbList = buildTodayBlockedLocked()
            st = buildStatsLocked(list)
        }
        _entries.value = list
        _todayBlockedEntries.value = tbList
        _stats.value = st
    }

    fun clearLog() {
        synchronized(lock) {
            ring.fill(null)
            head = 0
            size = 0
            todayBlockedRing.clear()
        }
        _entries.value = emptyList()
        _todayBlockedEntries.value = emptyList()
    }

    fun resetStats() {
        val payload = synchronized(lock) {
            refreshTimeCacheLocked()
            currentDay = LocalDate.now().toString()
            blockedToday = 0L
            totalQueriesToday = 0L
            cacheHitsToday = 0L
            cacheLookupsToday = 0L
            lastLatencyMs = 0L
            hourlyBlocked.fill(0L)
            hourlyAllowed.fill(0L)
            todayBlockedRing.clear()
            dailyHistory.clear()
            dailyHistory[currentDay] = DailyTotals()
            domainBlockCounts.clear()
            appBlockCounts.clear()
            appLabels.clear()
            appRecentBlockedTimestamps.clear()
            seenDomains.clear()
            seenDomains30d.clear()
            screenOffBlockedToday = 0L
            newDomainsToday = 0
            appScreenOffBlockCounts.clear()
            safeModePassed.clear()
            latencyRing.clear()
            activeStormAlert = null
            serializeStatsLocked().toString()
        }
        diskWriter.execute { writeStatsPayload(payload) }
        forceRefreshFlows()
    }

    fun getBlockedToday(): Long = synchronized(lock) { blockedToday }

    fun recentEntriesSnapshot(limit: Int = 200): List<DnsLogEntry> {
        val safeLimit = limit.coerceIn(1, capacity)
        return synchronized(lock) {
            val result = ArrayList<DnsLogEntry>(minOf(size, safeLimit))
            for (i in 0 until size) {
                val idx = (head - 1 - i + capacity) % capacity
                val item = ring[idx] ?: continue
                result.add(item)
                if (result.size >= safeLimit) break
            }
            result
        }
    }

    fun persistStatsAsync() {
        val payload = synchronized(lock) { serializeStatsLocked().toString() }
        diskWriter.execute { writeStatsPayload(payload) }
    }

    private fun writeStatsPayload(jsonStr: String) {
        try {
            val tmp = File(context.filesDir, "nullshield_stats.json.tmp")
            tmp.writeText(jsonStr, Charsets.UTF_8)
            if (!tmp.renameTo(statsFile)) {
                tmp.copyTo(statsFile, overwrite = true)
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    private fun refreshTimeCacheLocked() {
        val zone = ZoneId.systemDefault()
        val nowZdt = ZonedDateTime.now(zone)
        cachedHour = nowZdt.hour.coerceIn(0, 23)
        nextHourStartMs = nowZdt.withMinute(0).withSecond(0).withNano(0).plusHours(1).toInstant().toEpochMilli()
        nextDayStartMs = nowZdt.toLocalDate().plusDays(1).atStartOfDay(zone).toInstant().toEpochMilli()
    }

    private fun trackRetryStormLocked(pkg: String, label: String, nowMs: Long) {
        if (pkg == "android") return
        val dismissUntil = dismissedStormApps[pkg] ?: 0L
        if (dismissUntil > nowMs) return

        val dq = appRecentBlockedTimestamps.getOrPut(pkg) { ArrayDeque(64) }
        dq.addLast(nowMs)
        val windowStart = nowMs - 60_000L
        while (dq.isNotEmpty() && dq.peekFirst()!! < windowStart) {
            dq.removeFirst()
        }
        if (dq.size >= RETRY_STORM_THRESHOLD) {
            val current = activeStormAlert
            if (current == null || dq.size >= current.countPerMinute) {
                activeStormAlert = RetryStormAlert(pkg, label, dq.size)
            }
        }
    }

    private fun pruneStormAlertLocked(nowMs: Long) {
        val cur = activeStormAlert ?: return
        val dq = appRecentBlockedTimestamps[cur.appPackage]
        if (dq == null) {
            activeStormAlert = null
            return
        }
        val windowStart = nowMs - 60_000L
        while (dq.isNotEmpty() && dq.peekFirst()!! < windowStart) {
            dq.removeFirst()
        }
        if (dq.size < RETRY_STORM_THRESHOLD / 2) {
            activeStormAlert = null
        } else {
            activeStormAlert = cur.copy(countPerMinute = dq.size)
        }
    }

    private fun rolloverDayLocked(newDay: String) {
        dailyHistory[currentDay] = DailyTotals(blockedToday, totalQueriesToday)
        currentDay = newDay
        blockedToday = 0L
        totalQueriesToday = 0L
        cacheHitsToday = 0L
        cacheLookupsToday = 0L
        screenOffBlockedToday = 0L
        newDomainsToday = 0
        hourlyBlocked.fill(0L)
        hourlyAllowed.fill(0L)
        todayBlockedRing.clear()
        pruneOldDaysLocked()
        dailyHistory.getOrPut(currentDay) { DailyTotals() }
    }

    private fun pruneOldDaysLocked() {
        val cutoff = LocalDate.now().minusDays(29).toString()
        val iter = dailyHistory.keys.iterator()
        while (iter.hasNext()) {
            val k = iter.next()
            if (k < cutoff) iter.remove()
        }
    }

    private fun buildRecentUrlsLocked(ordered: List<DnsLogEntry>, limit: Int): List<RecentUrlEntry> {
        val map = LinkedHashMap<String, Pair<DnsLogEntry, Int>>()
        for (e in ordered) {
            val dom = e.domain.trimEnd('.').lowercase(Locale.ROOT)
            if (dom.isEmpty()) continue
            val prev = map[dom]
            if (prev == null) {
                map[dom] = e to 1
            } else {
                map[dom] = prev.first to (prev.second + 1)
            }
            if (map.size >= limit && prev == null) break
        }
        return map.values.map { (e, cnt) ->
            RecentUrlEntry(
                domain = e.domain,
                lastSeenMs = e.timestampMs,
                hitCount = cnt,
                lastAction = e.action,
                lastReason = e.reason,
                lastQueryType = e.queryType,
                lastLatencyMs = e.latencyMs,
                appLabel = e.appLabel,
                appPackage = e.appPackage,
                isFirstSeen = e.isFirstSeen,
                isFirstIn30d = e.isFirstIn30d,
                isScreenOff = e.isScreenOff,
                isWatchlisted = e.isWatchlisted
            )
        }
    }

    private fun trimMapLocked(map: HashMap<String, Long>, keepTop: Int) {
        val sorted = map.entries.sortedByDescending { it.value }.take(keepTop)
        map.clear()
        for (e in sorted) {
            map[e.key] = e.value
        }
    }

    private fun buildTodayBlockedLocked(): List<DnsLogEntry> {
        if (todayBlockedRing.isEmpty()) return emptyList()
        val out = ArrayList<DnsLogEntry>(todayBlockedRing.size)
        val it = todayBlockedRing.descendingIterator()
        while (it.hasNext()) out.add(it.next())
        return out
    }

    private fun buildOrderedListLocked(): List<DnsLogEntry> {
        val result = ArrayList<DnsLogEntry>(size)
        for (i in 0 until size) {
            val idx = (head - 1 - i + capacity) % capacity
            val item = ring[idx]
            if (item != null) result.add(item)
        }
        return result
    }

    private fun buildStatsLocked(precomputedOrdered: List<DnsLogEntry>? = null): StatsSnapshot {
        pruneOldDaysLocked()
        val todayDate = LocalDate.now()
        val weekCutoff = todayDate.minusDays(6).toString()
        val prevWeekStart = todayDate.minusDays(13).toString()

        var weekBlocked = 0L
        var weekTotal = 0L
        var prevWeekBlocked = 0L
        var prevWeekTotal = 0L
        var monthBlocked = 0L
        var monthTotal = 0L
        for ((dayKey, v) in dailyHistory) {
            monthBlocked += v.blocked
            monthTotal += v.total
            if (dayKey >= weekCutoff) {
                weekBlocked += v.blocked
                weekTotal += v.total
            } else if (dayKey >= prevWeekStart) {
                prevWeekBlocked += v.blocked
                prevWeekTotal += v.total
            }
        }

        val trend7d = ArrayList<DailyTrendPoint>(7)
        for (offset in 6 downTo 0) {
            val d = todayDate.minusDays(offset.toLong())
            val totals = dailyHistory[d.toString()]
            val blk = totals?.blocked ?: 0L
            val tot = totals?.total ?: 0L
            val alw = (tot - blk).coerceAtLeast(0L)
            val label = d.dayOfWeek.getDisplayName(TextStyle.SHORT, Locale.US)
            trend7d.add(DailyTrendPoint(label, blk, alw))
        }

        val trend30d = ArrayList<DailyTrendPoint>(30)
        for (offset in 29 downTo 0) {
            val d = todayDate.minusDays(offset.toLong())
            val totals = dailyHistory[d.toString()]
            val blk = totals?.blocked ?: 0L
            val tot = totals?.total ?: 0L
            val alw = (tot - blk).coerceAtLeast(0L)
            trend30d.add(DailyTrendPoint(d.dayOfMonth.toString(), blk, alw))
        }

        val topDomains = domainBlockCounts.entries
            .sortedByDescending { it.value }
            .take(8)
            .map { TopCounterItem(it.key, it.key, it.value) }

        val topApps = appBlockCounts.entries
            .sortedByDescending { it.value }
            .take(8)
            .map { TopCounterItem(it.key, appLabels[it.key] ?: it.key, it.value) }

        val orderedEntries = precomputedOrdered ?: buildOrderedListLocked()
        val topScreenOff = appScreenOffBlockCounts.entries
            .sortedByDescending { it.value }
            .take(8)
            .map { TopCounterItem(it.key, appLabels[it.key] ?: it.key, it.value) }

        return StatsSnapshot(
            blockedToday = blockedToday,
            totalQueriesToday = totalQueriesToday,
            blockedWeek = weekBlocked,
            totalQueriesWeek = weekTotal,
            blockedMonth = monthBlocked,
            totalQueriesMonth = monthTotal,
            prevWeekBlocked = prevWeekBlocked,
            prevWeekTotal = prevWeekTotal,
            screenOffBlockedToday = screenOffBlockedToday,
            newDomainsToday = newDomainsToday,
            cacheHitsToday = cacheHitsToday,
            cacheLookupsToday = cacheLookupsToday,
            lastLatencyMs = lastLatencyMs,
            latencyHistory = latencyRing.toList(),
            hourlyBlocked = hourlyBlocked.toList(),
            hourlyAllowed = hourlyAllowed.toList(),
            dailyTrend7d = trend7d,
            dailyTrend30d = trend30d,
            topBlockedDomains = topDomains,
            topTrackerApps = topApps,
            topScreenOffApps = topScreenOff,
            safeModePassedDomains = safeModePassed.toList(),
            recentUrls = buildRecentUrlsLocked(orderedEntries, 80),
            retryStormAlert = activeStormAlert
        )
    }

    private fun serializeStatsLocked(): JSONObject {
        pruneOldDaysLocked()
        val obj = JSONObject()
        obj.put("currentDay", currentDay)
        obj.put("blockedToday", blockedToday)
        obj.put("totalQueriesToday", totalQueriesToday)
        obj.put("cacheHitsToday", cacheHitsToday)
        obj.put("cacheLookupsToday", cacheLookupsToday)
        obj.put("screenOffBlockedToday", screenOffBlockedToday)
        obj.put("newDomainsToday", newDomainsToday)

        val hb = JSONArray()
        val ha = JSONArray()
        for (i in 0 until 24) {
            hb.put(hourlyBlocked[i])
            ha.put(hourlyAllowed[i])
        }
        obj.put("hourlyBlocked", hb)
        obj.put("hourlyAllowed", ha)

        val histObj = JSONObject()
        for ((day, totals) in dailyHistory) {
            val dObj = JSONObject()
            dObj.put("b", totals.blocked)
            dObj.put("t", totals.total)
            histObj.put(day, dObj)
        }
        obj.put("dailyHistory", histObj)

        val topDomArr = JSONArray()
        domainBlockCounts.entries.sortedByDescending { it.value }.take(30).forEach { e ->
            val o = JSONObject()
            o.put("k", e.key)
            o.put("c", e.value)
            topDomArr.put(o)
        }
        obj.put("topDomains", topDomArr)

        val topAppArr = JSONArray()
        appBlockCounts.entries.sortedByDescending { it.value }.take(30).forEach { e ->
            val o = JSONObject()
            o.put("k", e.key)
            o.put("l", appLabels[e.key] ?: e.key)
            o.put("c", e.value)
            topAppArr.put(o)
        }
        obj.put("topApps", topAppArr)
        val seenArr = JSONArray()
        val skip = (seenDomains.size - 2500).coerceAtLeast(0)
        var idx = 0
        for (d in seenDomains) {
            if (idx++ >= skip) seenArr.put(d)
        }
        obj.put("seenDomains", seenArr)
        return obj
    }

    private fun loadStatsFromDisk() {
        if (!statsFile.exists()) return
        try {
            val obj = JSONObject(statsFile.readText(Charsets.UTF_8))
            synchronized(lock) {
                val savedDay = obj.optString("currentDay", "")
                val today = LocalDate.now().toString()

                val histObj = obj.optJSONObject("dailyHistory")
                if (histObj != null) {
                    val keys = histObj.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val dObj = histObj.optJSONObject(k) ?: continue
                        dailyHistory[k] = DailyTotals(dObj.optLong("b", 0L), dObj.optLong("t", 0L))
                    }
                }

                if (savedDay == today) {
                    currentDay = today
                    blockedToday = obj.optLong("blockedToday", 0L)
                    totalQueriesToday = obj.optLong("totalQueriesToday", 0L)
                    cacheHitsToday = obj.optLong("cacheHitsToday", 0L)
                    cacheLookupsToday = obj.optLong("cacheLookupsToday", 0L)
                    screenOffBlockedToday = obj.optLong("screenOffBlockedToday", 0L)
                    newDomainsToday = obj.optInt("newDomainsToday", 0)
                    val hb = obj.optJSONArray("hourlyBlocked")
                    val ha = obj.optJSONArray("hourlyAllowed")
                    for (i in 0 until 24) {
                        if (hb != null && i < hb.length()) hourlyBlocked[i] = hb.optLong(i, 0L)
                        if (ha != null && i < ha.length()) hourlyAllowed[i] = ha.optLong(i, 0L)
                    }
                } else {
                    currentDay = today
                }
                pruneOldDaysLocked()
                dailyHistory[currentDay] = DailyTotals(blockedToday, totalQueriesToday)

                val domArr = obj.optJSONArray("topDomains")
                if (domArr != null) {
                    for (i in 0 until domArr.length()) {
                        val o = domArr.optJSONObject(i) ?: continue
                        val k = o.optString("k")
                        val c = o.optLong("c", 0L)
                        if (k.isNotBlank() && c > 0L) domainBlockCounts[k] = c
                    }
                }

                val appArr = obj.optJSONArray("topApps")
                if (appArr != null) {
                    for (i in 0 until appArr.length()) {
                        val o = appArr.optJSONObject(i) ?: continue
                        val k = o.optString("k")
                        val l = o.optString("l", k)
                        val c = o.optLong("c", 0L)
                        if (k.isNotBlank() && c > 0L) {
                            appBlockCounts[k] = c
                            appLabels[k] = l
                        }
                    }
                }

                val seenArr = obj.optJSONArray("seenDomains")
                if (seenArr != null) {
                    for (i in 0 until seenArr.length()) {
                        val d = seenArr.optString(i).trim().lowercase(Locale.ROOT)
                        if (d.isNotEmpty()) seenDomains.add(d)
                    }
                }
                _stats.value = buildStatsLocked()
            }
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val RETRY_STORM_THRESHOLD = 50
        private const val MAX_SEEN_DOMAINS = 6000
    }
}
