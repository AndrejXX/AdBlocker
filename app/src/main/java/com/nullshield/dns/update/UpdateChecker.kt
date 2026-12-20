package com.nullshield.dns.update

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import com.nullshield.dns.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class ReleaseInfo(
    val tagName: String,
    val title: String,
    val notes: String,
    val htmlUrl: String,
    val apkDownloadUrl: String?,
    val isNewer: Boolean
)

object UpdateChecker {

    suspend fun checkLatestRelease(repoSlug: String): Result<ReleaseInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanSlug = repoSlug.trim().trim('/')
            require(cleanSlug.contains('/')) { "Repository must be in owner/repo format" }
            val url = URL("https://api.github.com/repos/$cleanSlug/releases/latest")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10000
                readTimeout = 15000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
            }
            try {
                val code = conn.responseCode
                if (code == 404) {
                    throw IllegalStateException("No GitHub Releases published yet for $cleanSlug.")
                }
                if (code != 200) {
                    throw IllegalStateException("GitHub API returned HTTP $code")
                }
                val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val obj = JSONObject(body)
                val tag = obj.optString("tag_name", "").trim()
                val title = obj.optString("name", tag).ifBlank { tag }
                val notes = obj.optString("body", "").trim()
                val htmlUrl = obj.optString("html_url", "https://github.com/$cleanSlug/releases")

                var apkUrl: String? = null
                val assets = obj.optJSONArray("assets")
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val a = assets.optJSONObject(i) ?: continue
                        val name = a.optString("name", "")
                        if (name.endsWith(".apk", ignoreCase = true)) {
                            apkUrl = a.optString("browser_download_url", "").takeIf { it.isNotBlank() }
                            break
                        }
                    }
                }

                val newer = compareSemVer(tag, BuildConfig.VERSION_NAME) > 0
                ReleaseInfo(
                    tagName = tag,
                    title = title,
                    notes = notes,
                    htmlUrl = htmlUrl,
                    apkDownloadUrl = apkUrl,
                    isNewer = newer
                )
            } finally {
                conn.disconnect()
            }
        }
    }

    suspend fun downloadAndPrepareApk(context: Context, apkUrl: String): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val baseDir = context.externalCacheDir ?: context.cacheDir
            val updatesDir = File(baseDir, "updates").apply { mkdirs() }
            val outFile = File(updatesDir, "nullshield-update.apk")
            val tmpFile = File(updatesDir, "nullshield-update.apk.tmp")

            val conn = (URL(apkUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = true
                connectTimeout = 15000
                readTimeout = 30000
                setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
            }
            try {
                if (conn.responseCode != 200) {
                    throw IllegalStateException("APK download failed (HTTP ${conn.responseCode})")
                }
                BufferedInputStream(conn.inputStream, 32768).use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val buf = ByteArray(16384)
                        var read = input.read(buf)
                        while (read != -1) {
                            output.write(buf, 0, read)
                            read = input.read(buf)
                        }
                    }
                }
            } finally {
                conn.disconnect()
            }

            if (tmpFile.length() < 100_000L) {
                tmpFile.delete()
                throw IllegalStateException("Downloaded APK appears incomplete")
            }
            if (!tmpFile.renameTo(outFile)) {
                tmpFile.copyTo(outFile, overwrite = true)
                tmpFile.delete()
            }
            outFile
        }
    }

    fun buildInstallIntent(context: Context, apkFile: File): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun compareSemVer(remoteTag: String, localVersion: String): Int {
        val r = parseParts(remoteTag)
        val l = parseParts(localVersion)
        val len = maxOf(r.size, l.size)
        for (i in 0 until len) {
            val rv = r.getOrElse(i) { 0 }
            val lv = l.getOrElse(i) { 0 }
            if (rv != lv) return rv.compareTo(lv)
        }
        return 0
    }

    private fun parseParts(raw: String): List<Int> {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V").substringBefore("-").substringBefore("+")
        return cleaned.split('.').map { it.filter { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
    }
}
