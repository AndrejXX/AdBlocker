package com.nullshield.dns.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.time.LocalDate
import java.util.concurrent.atomic.AtomicLong

class ActivityLogBuffer(private val capacity: Int = 500) {

    private val lock = Any()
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

    private val _entries = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val entries: StateFlow<List<DnsLogEntry>> = _entries.asStateFlow()

    private val _stats = MutableStateFlow(StatsSnapshot())
    val stats: StateFlow<StatsSnapshot> = _stats.asStateFlow()

    @Volatile
    private var lastEmitMs = 0L

    fun record(
        domain: String,
        queryType: String,
        action: DnsAction,
        reason: DnsReason,
        latencyMs: Long,
        fromCache: Boolean
    ) {
        val nowMs = System.currentTimeMillis()
        val entry = DnsLogEntry(
            id = idGen.getAndIncrement(),
            timestampMs = nowMs,
            domain = domain,
            queryType = queryType,
            action = action,
            reason = reason,
            latencyMs = latencyMs
        )

        var snapshotList: List<DnsLogEntry>? = null
        var statsSnap: StatsSnapshot? = null

        synchronized(lock) {
            val today = LocalDate.now().toString()
            if (today != currentDay) {
                currentDay = today
                blockedToday = 0L
                totalQueriesToday = 0L
                cacheHitsToday = 0L
                cacheLookupsToday = 0L
            }

            ring[head] = entry
            head = (head + 1) % capacity
            if (size < capacity) size++

            totalQueriesToday++
            if (action == DnsAction.BLOCKED) {
                blockedToday++
            } else {
                cacheLookupsToday++
                if (fromCache) cacheHitsToday++
                if (latencyMs > 0) lastLatencyMs = latencyMs
            }

            if (nowMs - lastEmitMs >= 150L || size <= 20) {
                lastEmitMs = nowMs
                snapshotList = buildOrderedListLocked()
                statsSnap = buildStatsLocked()
            }
        }

        if (snapshotList != null) _entries.value = snapshotList!!
        if (statsSnap != null) _stats.value = statsSnap!!
    }

    fun forceRefreshFlows() {
        val list: List<DnsLogEntry>
        val st: StatsSnapshot
        synchronized(lock) {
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

    fun getBlockedToday(): Long = synchronized(lock) { blockedToday }

    private fun buildOrderedListLocked(): List<DnsLogEntry> {
        val result = ArrayList<DnsLogEntry>(size)
        for (i in 0 until size) {
            val idx = (head - 1 - i + capacity) % capacity
            val item = ring[idx]
            if (item != null) result.add(item)
        }
        return result
    }

    private fun buildStatsLocked(): StatsSnapshot = StatsSnapshot(
        blockedToday = blockedToday,
        totalQueriesToday = totalQueriesToday,
        cacheHitsToday = cacheHitsToday,
        cacheLookupsToday = cacheLookupsToday,
        lastLatencyMs = lastLatencyMs
    )
}
