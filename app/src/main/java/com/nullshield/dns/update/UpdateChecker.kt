package com.nullshield.dns.update

import android.content.Context
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import androidx.core.content.FileProvider
import com.nullshield.dns.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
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

            // 1. Try /releases/latest first
            fetchReleaseObject("https://api.github.com/repos/$cleanSlug/releases/latest", cleanSlug)?.let {
                return@runCatching it
            }

            // 2. Fallback: /releases?per_page=10 (catches pre-releases or releases without 'latest' flag)
            fetchHighestFromReleasesList("https://api.github.com/repos/$cleanSlug/releases?per_page=10", cleanSlug)?.let {
                return@runCatching it
            }

            // 3. Fallback: /tags?per_page=10
            fetchHighestFromTags("https://api.github.com/repos/$cleanSlug/tags?per_page=10", cleanSlug)?.let {
                return@runCatching it
            }

            // 4. Fallback: Follow https://github.com/<repo>/releases/latest redirect (immune to API rate limit!)
            fetchViaWebRedirect(cleanSlug)?.let {
                return@runCatching it
            }

            throw IllegalStateException("No GitHub Releases found for $cleanSlug (or GitHub API rate limit reached).")
        }
    }

    private fun fetchReleaseObject(apiUrl: String, cleanSlug: String): ReleaseInfo? {
        val conn = openGitHubConn(apiUrl)
        return try {
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            parseReleaseJson(JSONObject(body), cleanSlug)
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchHighestFromReleasesList(apiUrl: String, cleanSlug: String): ReleaseInfo? {
        val conn = openGitHubConn(apiUrl)
        return try {
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val arr = JSONArray(body)
            val parsed = mutableListOf<ReleaseInfo>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                if (obj.optBoolean("draft", false)) continue
                parseReleaseJson(obj, cleanSlug)?.let { parsed.add(it) }
            }
            // Prefer releases that have an APK asset, sorted by highest semver
            val withApk = parsed.filter { it.apkDownloadUrl != null }
            val pool = withApk.ifEmpty { parsed }
            pool.maxWithOrNull { a, b -> compareSemVer(a.tagName, b.tagName) }
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchHighestFromTags(apiUrl: String, cleanSlug: String): ReleaseInfo? {
        val conn = openGitHubConn(apiUrl)
        return try {
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val arr = JSONArray(body)
            var bestTag: String? = null
            for (i in 0 until arr.length()) {
                val tag = arr.optJSONObject(i)?.optString("name", "")?.trim().orEmpty()
                if (tag.isNotBlank() && (bestTag == null || compareSemVer(tag, bestTag) > 0)) {
                    bestTag = tag
                }
            }
            bestTag?.let { tag ->
                ReleaseInfo(
                    tagName = tag,
                    title = "Release $tag",
                    notes = "Found via GitHub Tags. Open GitHub to download APK.",
                    htmlUrl = "https://github.com/$cleanSlug/releases/tag/$tag",
                    apkDownloadUrl = null,
                    isNewer = compareSemVer(tag, BuildConfig.VERSION_NAME) > 0
                )
            }
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchViaWebRedirect(cleanSlug: String): ReleaseInfo? {
        return try {
            val conn = (URL("https://github.com/$cleanSlug/releases/latest").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
            }
            val loc = conn.getHeaderField("Location").orEmpty()
            conn.disconnect()
            if ("/releases/tag/" in loc) {
                val tag = loc.substringAfter("/releases/tag/").substringBefore("?").trim()
                if (tag.isNotBlank()) {
                    return ReleaseInfo(
                        tagName = tag,
                        title = "Release $tag",
                        notes = "Detected via GitHub Releases web page.",
                        htmlUrl = loc,
                        apkDownloadUrl = null,
                        isNewer = compareSemVer(tag, BuildConfig.VERSION_NAME) > 0
                    )
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun openGitHubConn(apiUrl: String): HttpURLConnection {
        return (URL(apiUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10000
            readTimeout = 15000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
        }
    }

    private fun parseReleaseJson(obj: JSONObject, cleanSlug: String): ReleaseInfo? {
        val tag = obj.optString("tag_name", "").trim()
        if (tag.isBlank()) return null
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
        return ReleaseInfo(
            tagName = tag,
            title = title,
            notes = notes,
            htmlUrl = htmlUrl,
            apkDownloadUrl = apkUrl,
            isNewer = newer
        )
    }

    suspend fun downloadAndPrepareApk(context: Context, apkUrl: String): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val baseDir = context.externalCacheDir ?: context.cacheDir
            val updatesDir = File(baseDir, "updates").apply { mkdirs() }
            val outFile = File(updatesDir, "nullshield-update.apk")
            val tmpFile = File(updatesDir, "nullshield-update.apk.tmp")

            var currentUrl = apkUrl
            var conn: HttpURLConnection? = null
            try {
                // Follow cross-host redirects manually (github.com -> objects.githubusercontent.com)
                for (hop in 0 until 8) {
                    val c = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                        instanceFollowRedirects = false
                        connectTimeout = 15000
                        readTimeout = 45000
                        setRequestProperty("User-Agent", "NullShield/${BuildConfig.VERSION_NAME}")
                        setRequestProperty("Accept", "application/octet-stream, */*")
                    }
                    val code = c.responseCode
                    if (code in setOf(301, 302, 303, 307, 308)) {
                        val loc = c.getHeaderField("Location").orEmpty()
                        c.disconnect()
                        if (loc.isBlank()) throw IllegalStateException("Empty redirect location (HTTP $code)")
                        currentUrl = URL(URL(currentUrl), loc).toString()
                    } else {
                        conn = c
                        break
                    }
                }
                val finalConn = conn ?: throw IllegalStateException("Too many redirects downloading APK")
                if (finalConn.responseCode != 200) {
                    throw IllegalStateException("APK download failed (HTTP ${finalConn.responseCode})")
                }
                BufferedInputStream(finalConn.inputStream, 32768).use { input ->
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
                conn?.disconnect()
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


    fun installApkSession(context: Context, apkFile: File, silent: Boolean): Boolean {
        return try {
            val installer = context.packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                setAppPackageName(context.packageName)
                setSize(apkFile.length())
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    setPackageSource(PackageInstaller.PACKAGE_SOURCE_OTHER)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    setRequestUpdateOwnership(true)
                }
            }

            val sessionId = installer.createSession(params)
            val session = installer.openSession(sessionId)
            try {
                apkFile.inputStream().use { input ->
                    session.openWrite("nullshield_update.apk", 0L, apkFile.length()).use { output ->
                        val buf = ByteArray(32768)
                        var read = input.read(buf)
                        while (read != -1) {
                            output.write(buf, 0, read)
                            read = input.read(buf)
                        }
                        session.fsync(output)
                    }
                }
                val callbackIntent = Intent(context, SilentInstallResultReceiver::class.java).apply {
                    putExtra(SilentInstallResultReceiver.EXTRA_SILENT, silent)
                    putExtra(SilentInstallResultReceiver.EXTRA_APK_PATH, apkFile.absolutePath)
                }
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                val pi = PendingIntent.getBroadcast(
                    context,
                    if (silent) 7401 else 7402,
                    callbackIntent,
                    flags
                )
                session.commit(pi.intentSender)
            } finally {
                session.close()
            }
            true
        } catch (_: Exception) {
            false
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
