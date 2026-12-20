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

        fun hashSubstring(s: String, start: Int, end: Int): Long {
            var h = -3750763034362895579L
            for (i in start until end) {
                var c = s[i].code
                if (c in 65..90) c += 32
                h = h xor c.toLong()
                h *= 1099511628211L
            }
            h = (h xor (h ushr 30)) * -4658895280553007687L
            h = (h xor (h ushr 27)) * -7723592293110705685L
            h = h xor (h ushr 31)
            return if (h == 0L) 1L else h
        }

        fun fromHashes(hashes: LongArray, count: Int): CompactHashSet64 {
            if (count <= 0) return EMPTY
            var cap = 16
            val target = ((count.toLong() * 10L) / 6L) + 1L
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

/**
 * Lightweight mutable primitive Long hash set for tracking cross-list duplicates & overlap during sync.
 */
class MutableLongHashSet(initialPowerOfTwo: Int = 65536) {
    private var table: LongArray
    private var mask: Int
    private var threshold: Int
    var size: Int = 0
        private set

    init {
        var cap = 16
        while (cap < initialPowerOfTwo && cap < (1 shl 23)) cap = cap shl 1
        table = LongArray(cap)
        mask = cap - 1
        threshold = (cap * 6) / 10
    }

    fun add(rawHash: Long): Boolean {
        val key = if (rawHash == 0L) 1L else rawHash
        if (size >= threshold) rehash()
        var slot = (key.toInt() xor (key ushr 32).toInt()) and mask
        while (true) {
            val existing = table[slot]
            if (existing == 0L) {
                table[slot] = key
                size++
                return true
            }
            if (existing == key) return false
            slot = (slot + 1) and mask
        }
    }

    private fun rehash() {
        val newCap = table.size shl 1
        if (newCap > (1 shl 24)) return
        val newTable = LongArray(newCap)
        val newMask = newCap - 1
        for (v in table) {
            if (v == 0L) continue
            var slot = (v.toInt() xor (v ushr 32).toInt()) and newMask
            while (newTable[slot] != 0L) {
                slot = (slot + 1) and newMask
            }
            newTable[slot] = v
        }
        table = newTable
        mask = newMask
        threshold = (newCap * 6) / 10
    }
}
