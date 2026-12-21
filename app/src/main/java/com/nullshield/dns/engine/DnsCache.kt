package com.nullshield.dns.engine

import android.util.LruCache

data class CacheLookupResult(
    val responseBytes: ByteArray,
    val isStale: Boolean,
    val shouldRevalidate: Boolean
)

data class DnsCacheSnapshotEntry(
    val domain: String,
    val qtypeName: String,
    val remainingTtlSec: Long,
    val isStale: Boolean
)

class DnsCache(maxEntries: Int = 2048) {

    private data class CacheEntry(
        val domain: String,
        val qtype: Int,
        val responseBytes: ByteArray,
        val expiresAtMs: Long,
        val staleUntilMs: Long,
        var refreshInFlight: Boolean = false
    )

    private val lock = Any()
    private val cache = LruCache<String, CacheEntry>(maxEntries)

    fun getWithSwr(domain: String, qtype: Int, requestTxId: Int, allowStale: Boolean): CacheLookupResult? {
        val key = "$domain|$qtype"
        val now = System.currentTimeMillis()
        var isStale = false
        var shouldRevalidate = false
        val bytes = synchronized(lock) {
            val found = cache.get(key) ?: return null
            when {
                found.expiresAtMs > now -> {
                    isStale = false
                    shouldRevalidate = false
                    found.responseBytes
                }
                allowStale && found.staleUntilMs > now -> {
                    isStale = true
                    if (!found.refreshInFlight) {
                        found.refreshInFlight = true
                        shouldRevalidate = true
                    } else {
                        shouldRevalidate = false
                    }
                    found.responseBytes
                }
                else -> {
                    cache.remove(key)
                    null
                }
            }
        } ?: return null

        return CacheLookupResult(
            responseBytes = DnsCodec.rewriteTransactionId(bytes, requestTxId),
            isStale = isStale,
            shouldRevalidate = shouldRevalidate
        )
    }

    fun snapshotEntries(limit: Int = 150): List<DnsCacheSnapshotEntry> {
        val now = System.currentTimeMillis()
        val snap = synchronized(lock) { cache.snapshot() }
        val result = ArrayList<DnsCacheSnapshotEntry>(minOf(snap.size, limit))
        // LruCache.snapshot() returns entries from least-recently-used to most-recently-used -> reverse for freshest first
        val entries = snap.values.toList().asReversed()
        for (e in entries) {
            if (e.staleUntilMs <= now) continue
            val isStale = e.expiresAtMs <= now
            val remSec = if (isStale) 0L else ((e.expiresAtMs - now) / 1000L).coerceAtLeast(1L)
            result.add(
                DnsCacheSnapshotEntry(
                    domain = e.domain,
                    qtypeName = qtypeToName(e.qtype),
                    remainingTtlSec = remSec,
                    isStale = isStale
                )
            )
            if (result.size >= limit) break
        }
        return result
    }

    fun size(): Int = synchronized(lock) { cache.size() }

    fun markRefreshComplete(domain: String, qtype: Int) {
        val key = "$domain|$qtype"
        synchronized(lock) {
            cache.get(key)?.refreshInFlight = false
        }
    }

    fun put(domain: String, qtype: Int, responseBytes: ByteArray) {
        if (responseBytes.size < 12) return
        val rcode = responseBytes[3].toInt() and 0x0F
        if (rcode != 0 && rcode != 3) return
        val ttlSec = DnsCodec.extractMinTtl(responseBytes).coerceIn(30, 3600)
        val now = System.currentTimeMillis()
        val expiresAt = now + (ttlSec * 1000L)
        val staleUntil = expiresAt + STALE_GRACE_MS
        val key = "$domain|$qtype"
        synchronized(lock) {
            cache.put(
                key,
                CacheEntry(domain, qtype, responseBytes.copyOf(), expiresAt, staleUntil, refreshInFlight = false)
            )
        }
    }

    fun removeDomain(rawDomain: String): Int {
        val target = rawDomain.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
        if (target.isEmpty()) return 0
        var removed = 0
        synchronized(map) {
            val iter = map.entries.iterator()
            while (iter.hasNext()) {
                val k = iter.next().key
                if (k.startsWith("$target|")) {
                    iter.remove()
                    removed++
                }
            }
        }
        return removed
    }

    fun clear() {
        synchronized(lock) {
            cache.evictAll()
        }
    }

    private fun qtypeToName(qtype: Int): String = when (qtype) {
        1 -> "A"
        28 -> "AAAA"
        65 -> "HTTPS"
        64 -> "SVCB"
        5 -> "CNAME"
        16 -> "TXT"
        15 -> "MX"
        33 -> "SRV"
        else -> "T$qtype"
    }

    companion object {
        private const val STALE_GRACE_MS = 24L * 60L * 60L * 1000L
    }
}
