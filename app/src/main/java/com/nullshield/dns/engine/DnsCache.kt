package com.nullshield.dns.engine

import android.util.LruCache

data class CacheLookupResult(
    val responseBytes: ByteArray,
    val isStale: Boolean,
    val shouldRevalidate: Boolean
)

class DnsCache(maxEntries: Int = 2048) {

    private data class CacheEntry(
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
            cache.put(key, CacheEntry(responseBytes.copyOf(), expiresAt, staleUntil, refreshInFlight = false))
        }
    }

    fun clear() {
        synchronized(lock) {
            cache.evictAll()
        }
    }

    companion object {
        private const val STALE_GRACE_MS = 24L * 60L * 60L * 1000L
    }
}
