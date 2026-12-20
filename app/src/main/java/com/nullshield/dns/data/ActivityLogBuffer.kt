package com.nullshield.dns.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.LocalDate
import java.time.LocalTime
import java.util.concurrent.atomic.AtomicLong

class ActivityLogBuffer(
    private val context: Context,
    private val capacity: Int = 500
) {
    private data class DailyTotals(
        var blocked: Long = 0L,
        var total: Long = 0L
    )

    private val lock = Any()
    private val statsFile = File(context.filesDir, "nullshield_stats.json")
    private val ring = arrayOfNulls<DnsLogEntry>(capacity)
    private var head = 0
    private var size = 0
    private val idGen = AtomicLong(1L)

    private var currentDay = LocalDate.now().toString()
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

    private val _entries = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val entries: StateFlow<List<DnsLogEntry>> = _entries.asStateFlow()

    private val _stats = MutableStateFlow(StatsSnapshot())
    val stats: StateFlow<StatsSnapshot> = _stats.asStateFlow()

    @Volatile
    private var lastEmitMs = 0L

    @Volatile
    private var lastPersistMs = 0L

    init {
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
        appLabel: String = ""
    ) {
        val nowMs = System.currentTimeMillis()
        val entry = DnsLogEntry(
            id = idGen.getAndIncrement(),
            timestampMs = nowMs,
            domain = domain,
            queryType = queryType,
            action = action,
            reason = reason,
            latencyMs = latencyMs,
            appPackage = appPackage,
            appLabel = appLabel
        )

        var snapshotList: List<DnsLogEntry>? = null
        var statsSnap: StatsSnapshot? = null
        var shouldPersist = false

        synchronized(lock) {
            val today = LocalDate.now().toString()
            if (today != currentDay) {
                rolloverDayLocked(today)
            }

            ring[head] = entry
            head = (head + 1) % capacity
            if (size < capacity) size++

            val hour = LocalTime.now().hour.coerceIn(0, 23)
            totalQueriesToday++
            val dayEntry = dailyHistory.getOrPut(currentDay) { DailyTotals() }
            dayEntry.total = totalQueriesToday

            if (action == DnsAction.BLOCKED) {
                blockedToday++
                dayEntry.blocked = blockedToday
                hourlyBlocked[hour]++

                val domCount = (domainBlockCounts[domain] ?: 0L) + 1L
                domainBlockCounts[domain] = domCount
                if (domainBlockCounts.size > 400) {
                    trimMapLocked(domainBlockCounts, 150)
                }

                if (appPackage.isNotBlank()) {
                    appBlockCounts[appPackage] = (appBlockCounts[appPackage] ?: 0L) + 1L
                    if (appLabel.isNotBlank()) appLabels[appPackage] = appLabel
                }
            } else {
                hourlyAllowed[hour]++
                cacheLookupsToday++
                if (fromCache) cacheHitsToday++
                if (latencyMs > 0) lastLatencyMs = latencyMs
            }

            if (nowMs - lastEmitMs >= 150L || size <= 20) {
                lastEmitMs = nowMs
                snapshotList = buildOrderedListLocked()
                statsSnap = buildStatsLocked()
            }

            if (nowMs - lastPersistMs >= 30_000L) {
                lastPersistMs = nowMs
                shouldPersist = true
            }
        }

        if (snapshotList != null) _entries.value = snapshotList!!
        if (statsSnap != null) _stats.value = statsSnap!!
        if (shouldPersist) persistStatsNow()
    }

    fun forceRefreshFlows() {
        val list: List<DnsLogEntry>
        val st: StatsSnapshot
        synchronized(lock) {
            val today = LocalDate.now().toString()
            if (today != currentDay) rolloverDayLocked(today)
            list = buildOrderedListLocked()
            st = buildStatsLocked()
        }
        _entries.value = list
        _stats.value = st
    }

    fun clearLog() {
        synchronized(lock) {
            ring.fill(null)
            head = 0
            size = 0
        }
        _entries.value = emptyList()
    }

    fun resetStats() {
        synchronized(lock) {
            currentDay = LocalDate.now().toString()
            blockedToday = 0L
            totalQueriesToday = 0L
            cacheHitsToday = 0L
            cacheLookupsToday = 0L
            lastLatencyMs = 0L
            hourlyBlocked.fill(0L)
            hourlyAllowed.fill(0L)
            dailyHistory.clear()
            dailyHistory[currentDay] = DailyTotals()
            domainBlockCounts.clear()
            appBlockCounts.clear()
            appLabels.clear()
        }
        persistStatsNow()
        forceRefreshFlows()
    }

    fun getBlockedToday(): Long = synchronized(lock) { blockedToday }

    fun persistStatsNow() {
        val jsonStr = synchronized(lock) { serializeStatsLocked().toString() }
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

    private fun rolloverDayLocked(newDay: String) {
        dailyHistory[currentDay] = DailyTotals(blockedToday, totalQueriesToday)
        currentDay = newDay
        blockedToday = 0L
        totalQueriesToday = 0L
        cacheHitsToday = 0L
        cacheLookupsToday = 0L
        hourlyBlocked.fill(0L)
        hourlyAllowed.fill(0L)
        pruneOldDaysLocked()
        dailyHistory.getOrPut(currentDay) { DailyTotals() }
    }

    private fun pruneOldDaysLocked() {
        val cutoff = LocalDate.now().minusDays(6).toString()
        val iter = dailyHistory.keys.iterator()
        while (iter.hasNext()) {
            val k = iter.next()
            if (k < cutoff) iter.remove()
        }
    }

    private fun trimMapLocked(map: HashMap<String, Long>, keepTop: Int) {
        val sorted = map.entries.sortedByDescending { it.value }.take(keepTop)
        map.clear()
        for (e in sorted) {
            map[e.key] = e.value
        }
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

    private fun buildStatsLocked(): StatsSnapshot {
        pruneOldDaysLocked()
        var weekBlocked = 0L
        var weekTotal = 0L
        for (v in dailyHistory.values) {
            weekBlocked += v.blocked
            weekTotal += v.total
        }

        val topDomains = domainBlockCounts.entries
            .sortedByDescending { it.value }
            .take(5)
            .map { TopCounterItem(it.key, it.key, it.value) }

        val topApps = appBlockCounts.entries
            .sortedByDescending { it.value }
            .take(5)
            .map { TopCounterItem(it.key, appLabels[it.key] ?: it.key, it.value) }

        return StatsSnapshot(
            blockedToday = blockedToday,
            totalQueriesToday = totalQueriesToday,
            blockedWeek = weekBlocked,
            totalQueriesWeek = weekTotal,
            cacheHitsToday = cacheHitsToday,
            cacheLookupsToday = cacheLookupsToday,
            lastLatencyMs = lastLatencyMs,
            hourlyBlocked = hourlyBlocked.toList(),
            hourlyAllowed = hourlyAllowed.toList(),
            topBlockedDomains = topDomains,
            topTrackerApps = topApps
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

                _stats.value = buildStatsLocked()
            }
        } catch (_: Exception) {
        }
    }
}
