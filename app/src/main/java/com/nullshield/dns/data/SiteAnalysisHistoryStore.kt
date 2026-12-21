package com.nullshield.dns.data

import android.content.Context
import com.nullshield.dns.engine.SiteForensicsReport
import org.json.JSONArray
import java.io.File
import java.util.Locale

class SiteAnalysisHistoryStore(context: Context) {

    private val file = File(context.filesDir, "site_analysis_history.json")
    private val lock = Any()
    private val maxItems = 50

    fun loadAll(): List<SiteForensicsReport> = synchronized(lock) {
        if (!file.exists()) return emptyList()
        return try {
            val arr = JSONArray(file.readText(Charsets.UTF_8))
            val out = ArrayList<SiteForensicsReport>(arr.length())
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { out.add(SiteForensicsReport.fromJsonObject(it)) }
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun findLatestForDomain(domain: String): SiteForensicsReport? {
        val norm = domain.trim().lowercase(Locale.ROOT)
        return loadAll().firstOrNull { it.domain.equals(norm, ignoreCase = true) }
    }

    fun save(report: SiteForensicsReport) = synchronized(lock) {
        val existing = loadAll().filterNot { it.domain.equals(report.domain, ignoreCase = true) }
        val updated = (listOf(report) + existing).take(maxItems)
        persistLocked(updated)
    }

    fun remove(domain: String) = synchronized(lock) {
        val updated = loadAll().filterNot { it.domain.equals(domain, ignoreCase = true) }
        persistLocked(updated)
    }

    fun clear() = synchronized(lock) {
        runCatching { file.delete() }
    }

    private fun persistLocked(items: List<SiteForensicsReport>) {
        runCatching {
            val arr = JSONArray()
            items.forEach { arr.put(it.toJsonObject()) }
            val tmp = File(file.parentFile, "site_analysis_history.tmp")
            tmp.writeText(arr.toString(), Charsets.UTF_8)
            if (file.exists()) file.delete()
            tmp.renameTo(file)
        }
    }
}
