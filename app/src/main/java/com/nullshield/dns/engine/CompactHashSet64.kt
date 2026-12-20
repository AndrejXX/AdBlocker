package com.nullshield.dns.engine

import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * Ultra-compact open-addressed 64-bit hash set backed by a single primitive LongArray.
 * Supports 300,000+ domains in ~4-8 MB RAM with sub-microsecond, zero-allocation lookups.
 */
class CompactHashSet64 private constructor(
    private val table: LongArray,
    val size: Int
) {
    private val mask: Int = table.size - 1

    fun isEmpty(): Boolean = size == 0

    fun contains(hash: Long): Boolean {
        if (size == 0) return false
        val key = if (hash == 0L) 1L else hash
        var slot = (key.toInt() xor (key ushr 32).toInt()) and mask
        while (true) {
            val existing = table[slot]
            if (existing == 0L) return false
            if (existing == key) return true
            slot = (slot + 1) and mask
        }
    }

    fun containsSubstring(domain: String, start: Int, end: Int): Boolean {
        if (size == 0) return false
        return contains(hashSubstring(domain, start, end))
    }

    fun writeTo(out: DataOutputStream) {
        out.writeInt(table.size)
        out.writeInt(size)
        for (v in table) {
            out.writeLong(v)
        }
    }

    companion object {
        val EMPTY = CompactHashSet64(LongArray(1), 0)

        fun hashDomain(domain: String): Long = hashSubstring(domain, 0, domain.length)

        /**
         * FNV-1a 64-bit over lowercase ASCII characters followed by SplitMix64 avalanche finalizer.
         * Zero allocations on hot DNS lookup path.
         */
        fun hashSubstring(s: String, start: Int, end: Int): Long {
            var h = -3750763034362895579L // 0xcbf29ce484222325L
            for (i in start until end) {
                var c = s[i].code
                if (c in 65..90) c += 32 // fast ASCII lowercase
                h = h xor c.toLong()
                h *= 1099511628211L // 0x100000001b3L
            }
            // SplitMix64 finalizer for uniform bit distribution
            h = (h xor (h ushr 30)) * -4658895280553007687L
            h = (h xor (h ushr 27)) * -7723592293110705685L
            h = h xor (h ushr 31)
            return if (h == 0L) 1L else h
        }

        fun fromHashes(hashes: LongArray, count: Int): CompactHashSet64 {
            if (count <= 0) return EMPTY
            var cap = 16
            val target = ((count.toLong() * 10L) / 6L) + 1L // <= 60% load factor
            while (cap < target && cap < (1 shl 24)) {
                cap = cap shl 1
            }
            val table = LongArray(cap)
            val mask = cap - 1
            var inserted = 0
            for (i in 0 until count) {
                val raw = hashes[i]
                val key = if (raw == 0L) 1L else raw
                var slot = (key.toInt() xor (key ushr 32).toInt()) and mask
                while (true) {
                    val existing = table[slot]
                    if (existing == 0L) {
                        table[slot] = key
                        inserted++
                        break
                    }
                    if (existing == key) break
                    slot = (slot + 1) and mask
                }
            }
            return CompactHashSet64(table, inserted)
        }

        fun readFrom(input: DataInputStream): CompactHashSet64 {
            val cap = input.readInt()
            val sz = input.readInt()
            if (cap <= 0 || cap > (1 shl 24) || (cap and (cap - 1)) != 0) {
                throw IllegalStateException("Corrupt CompactHashSet64 capacity: $cap")
            }
            val table = LongArray(cap)
            for (i in 0 until cap) {
                table[i] = input.readLong()
            }
            return CompactHashSet64(table, sz)
        }
    }
}

/**
 * Growable primitive Long buffer used during blocklist compilation to avoid boxing Long objects.
 */
class PrimitiveLongList(initialCapacity: Int = 1024) {
    var array: LongArray = LongArray(initialCapacity)
        private set
    var size: Int = 0
        private set

    fun add(value: Long) {
        if (size == array.size) {
            array = array.copyOf(array.size * 2)
        }
        array[size++] = value
    }

    fun toCompactSet(): CompactHashSet64 = CompactHashSet64.fromHashes(array, size)
}
