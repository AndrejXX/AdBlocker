package com.nullshield.dns.engine

import android.util.LruCache

class DnsCache(maxEntries: Int = 2048) {

    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long
    )

    private val lock = Any()
    private val cache = LruCache<String, CacheEntry>(maxEntries)

    fun get(domain: String, qtype: Int, requestTxId: Int): ByteArray? {
        val key = "$domain|$qtype"
        val now = System.currentTimeMillis()
        val entry = synchronized(lock) {
            val found = cache.get(key)
            if (found != null && found.expiresAtMs > now) {
                found
            } else {
                if (found != null) cache.remove(key)
                null
            }
        } ?: return null

        return DnsCodec.rewriteTransactionId(entry.responseBytes, requestTxId)
    }

    fun put(domain: String, qtype: Int, responseBytes: ByteArray) {
        if (responseBytes.size < 12) return
        val rcode = responseBytes[3].toInt() and 0x0F
        // Only cache NOERROR (0) and NXDOMAIN (3)
        if (rcode != 0 && rcode != 3) return
        val ttlSec = DnsCodec.extractMinTtl(responseBytes).coerceIn(30, 3600)
        val expiresAt = System.currentTimeMillis() + (ttlSec * 1000L)
        val key = "$domain|$qtype"
        synchronized(lock) {
            cache.put(key, CacheEntry(responseBytes.copyOf(), expiresAt))
        }
    }

    fun clear() {
        synchronized(lock) {
            cache.evictAll()
        }
    }
}
