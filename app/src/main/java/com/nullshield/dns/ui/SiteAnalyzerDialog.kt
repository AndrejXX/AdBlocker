package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.ColorUtils
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.DnsReason
import com.nullshield.dns.data.UpstreamPreset
import com.nullshield.dns.engine.DnsCodec
import com.nullshield.dns.engine.DnsUpstreamResolver
import com.nullshield.dns.engine.DomainEngine
import com.nullshield.dns.ui.theme.AppThemeCatalog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import kotlin.math.ln

object SiteAnalyzerDialog {

    private data class AnalysisResult(
        val domain: String,
        val rootDomain: String,
        val riskScore: Int,
        val riskLabel: String,
        val reportText: String
    )

    fun show(context: Context, app: NullShieldApp, prefill: String = "") {
        val theme = AppThemeCatalog.byId(app.configStore.current.themeId)
        val dp = context.resources.displayMetrics.density
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (16 * dp).toInt()
            setPadding(pad, pad, pad, pad)
            val bg = if (theme.isLight) theme.surface else ColorUtils.blendARGB(theme.bg, theme.surface, 0.72f)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 20f * dp
                setColor(bg)
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 155))
            }
        }

        val titleTv = TextView(context).apply {
            text = "Deep Site Analyzer"
            textSize = 18f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
        }
        val subTv = TextView(context).apply {
            text = "LOCAL ENGINE · LIVE MALWARE · DNS · TLS · RDAP"
            textSize = 10f
            setTextColor(theme.textSecondary)
            setPadding(0, (2 * dp).toInt(), 0, (10 * dp).toInt())
        }
        root.addView(titleTv)
        root.addView(subTv)

        val inputRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val etDomain = EditText(context).apply {
            hint = "Enter domain or URL (e.g. example.com)"
            setText(prefill)
            setSingleLine(true)
            setTextColor(theme.textPrimary)
            setHintTextColor(theme.textTertiary)
            textSize = 13f
            setPadding((12 * dp).toInt(), (10 * dp).toInt(), (12 * dp).toInt(), (10 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.surfaceVariant)
                setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        val btnAnalyze = TextView(context).apply {
            text = "SCAN"
            textSize = 12f
            setTypeface(typeface, Typeface.BOLD)
            val onAccent = if (ColorUtils.calculateLuminance(theme.accent) > 0.45) Color.parseColor("#041510") else Color.WHITE
            setTextColor(onAccent)
            gravity = Gravity.CENTER
            setPadding((14 * dp).toInt(), (11 * dp).toInt(), (14 * dp).toInt(), (11 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.accent)
            }
        }
        inputRow.addView(etDomain, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        inputRow.addView(btnAnalyze, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginStart = (8 * dp).toInt()
        })
        root.addView(inputRow)

        val progress = ProgressBar(context).apply {
            visibility = View.GONE
            setPadding(0, (12 * dp).toInt(), 0, (4 * dp).toInt())
        }
        root.addView(progress, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        val badgeVerdict = TextView(context).apply {
            visibility = View.GONE
            textSize = 13f
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding((12 * dp).toInt(), (8 * dp).toInt(), (12 * dp).toInt(), (8 * dp).toInt())
        }
        root.addView(badgeVerdict, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = (10 * dp).toInt()
        })

        val tvReport = TextView(context).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textPrimary)
            setLineSpacing(2f * dp, 1.05f)
            setTextIsSelectable(true)
        }
        val scroll = ScrollView(context).apply {
            visibility = View.GONE
            addView(tvReport)
        }
        val maxScrollH = (context.resources.displayMetrics.heightPixels * 0.42f).toInt()
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, maxScrollH).apply {
            topMargin = (8 * dp).toInt()
        })

        // 1-Tap Action Row (ALLOW / BLOCK * / PIN / COPY)
        val actionRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(0, (10 * dp).toInt(), 0, 0)
        }
        fun makeActionPill(label: String, color: Int): TextView = TextView(context).apply {
            text = label
            textSize = 10f
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(color)
            gravity = Gravity.CENTER
            setPadding((10 * dp).toInt(), (7 * dp).toInt(), (10 * dp).toInt(), (7 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 10f * dp
                setColor(ColorUtils.blendARGB(theme.surface, color, 0.16f))
                setStroke((1 * dp).toInt().coerceAtLeast(1), color)
            }
        }
        val btnAllow = makeActionPill("ALLOW", theme.accent)
        val btnBlock = makeActionPill("BLOCK *", theme.danger)
        val btnPin = makeActionPill("PIN", theme.warning)
        val btnCopy = makeActionPill("COPY", theme.info)
        val pillLp = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = (5 * dp).toInt() }
        actionRow.addView(btnAllow, pillLp)
        actionRow.addView(btnBlock, pillLp)
        actionRow.addView(btnPin, pillLp)
        actionRow.addView(btnCopy, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(actionRow)

        val btnClose = TextView(context).apply {
            text = "Close"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            gravity = Gravity.CENTER
            setPadding((18 * dp).toInt(), (9 * dp).toInt(), (18 * dp).toInt(), (9 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.surfaceVariant)
                setStroke((1 * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        root.addView(btnClose, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.END
            topMargin = (10 * dp).toInt()
        })

        val dialog = MaterialAlertDialogBuilder(context).setView(root).create()
        btnClose.setOnClickListener { dialog.dismiss() }
        dialog.setOnDismissListener { scope.cancel() }

        var lastResult: AnalysisResult? = null

        fun runScan() {
            val raw = etDomain.text?.toString().orEmpty().trim()
            val cleaned = raw.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore("?").substringBefore(":")
            val domain = ConfigStore.normalizeDomain(cleaned)
            if (domain == null) {
                Toast.makeText(context, "Enter a valid domain (e.g. example.com)", Toast.LENGTH_SHORT).show()
                return
            }
            progress.visibility = View.VISIBLE
            badgeVerdict.visibility = View.GONE
            scroll.visibility = View.GONE
            actionRow.visibility = View.GONE

            scope.launch {
                val res = withContext(Dispatchers.IO) { analyzeDomain(app, domain) }
                lastResult = res
                progress.visibility = View.GONE
                val vColor = when {
                    res.riskScore >= 70 -> theme.danger
                    res.riskScore >= 35 -> theme.warning
                    else -> theme.accent
                }
                badgeVerdict.text = "RISK ${res.riskScore}/100 · ${res.riskLabel}"
                badgeVerdict.setTextColor(vColor)
                badgeVerdict.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 12f * dp
                    setColor(ColorUtils.blendARGB(theme.surface, vColor, 0.16f))
                    setStroke((1.5f * dp).toInt().coerceAtLeast(1), vColor)
                }
                badgeVerdict.visibility = View.VISIBLE
                tvReport.text = res.reportText
                scroll.visibility = View.VISIBLE
                actionRow.visibility = View.VISIBLE
            }
        }

        btnAnalyze.setOnClickListener { runScan() }
        btnAllow.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            app.configStore.addWhitelist(r.domain, includeSubdomains = false)
            app.activityLog.reclassifyDomain(r.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, false)
            Toast.makeText(context, "Allowed: ${r.domain}", Toast.LENGTH_SHORT).show()
        }
        btnBlock.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            app.configStore.addBlacklist(r.rootDomain, includeSubdomains = true)
            app.activityLog.reclassifyDomain(r.rootDomain, DnsAction.BLOCKED, DnsReason.USER_BLACKLIST, true)
            Toast.makeText(context, "Blocked *.${r.rootDomain}", Toast.LENGTH_SHORT).show()
        }
        btnPin.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            val added = app.configStore.toggleWatchlistDomain(r.domain)
            Toast.makeText(context, if (added) "Pinned ${r.domain}" else "Unpinned ${r.domain}", Toast.LENGTH_SHORT).show()
        }
        btnCopy.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("site_analysis", r.reportText))
            Toast.makeText(context, "Report copied to clipboard", Toast.LENGTH_SHORT).show()
        }

        dialog.show()
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setLayout((context.resources.displayMetrics.widthPixels * 0.94f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        if (prefill.isNotBlank()) runScan()
    }

    private suspend fun analyzeDomain(app: NullShieldApp, domain: String): AnalysisResult {
        val rootDomain = DomainEngine.extractRootDomain(domain).ifBlank { domain }
        val local = app.domainEngine.explain(domain)
        val entropy = computeEntropy(rootDomain.substringBefore('.'))
        val isPunycode = domain.startsWith("xn--") || domain.contains(".xn--")

        var risk = 0
        if (local.action == DnsAction.BLOCKED) risk += 40
        if (isPunycode) risk += 35
        if (entropy >= 3.7) risk += 15

        // Parallel network checks
        return kotlinx.coroutines.coroutineScope {
            val cfMalwareDef = async { checkResolverBlocks(domain, "https://security.cloudflare-dns.com/dns-query") }
            val quad9Def = async { checkResolverBlocks(domain, "https://dns.quad9.net/dns-query") }
            val dnsJsonDef = async { fetchJson("https://cloudflare-dns.com/dns-query?name=$domain&type=A", acceptDnsJson = true) }
            val tlsDef = async { probeHttpsAndTls(domain) }
            val rdapDef = async { fetchJson("https://rdap.org/domain/$rootDomain", acceptDnsJson = false) }

            val cfBlocked = cfMalwareDef.await()
            val q9Blocked = quad9Def.await()
            val dnsJson = dnsJsonDef.await()
            val tls = tlsDef.await()
            val rdap = rdapDef.await()

            if (cfBlocked == true) risk += 45
            if (q9Blocked == true) risk += 45

            // Extract IPs & CNAMEs from DoH JSON
            val ips = mutableListOf<String>()
            val cnames = mutableListOf<String>()
            val answers = dnsJson?.optJSONArray("Answer")
            if (answers != null) {
                for (i in 0 until answers.length()) {
                    val a = answers.optJSONObject(i) ?: continue
                    val type = a.optInt("type", 0)
                    val data = a.optString("data", "").trimEnd('.')
                    if (type == 1 || type == 28) ips.add(data)
                    if (type == 5) cnames.add(data)
                }
            }
            val firstIp = ips.firstOrNull() ?: runCatching { InetAddress.getByName(domain).hostAddress }.getOrNull()
            val ipInfo = if (!firstIp.isNullOrBlank()) fetchJson("https://ipwho.is/$firstIp", acceptDnsJson = false) else null

            val cnameBlocked = cnames.any { app.domainEngine.evaluate(it).action == DnsAction.BLOCKED }
            if (cnameBlocked) risk += 25

            // Domain age from RDAP
            var regDate = ""
            var ageDays: Long? = null
            val events = rdap?.optJSONArray("events")
            if (events != null) {
                for (i in 0 until events.length()) {
                    val ev = events.optJSONObject(i) ?: continue
                    if (ev.optString("eventAction") == "registration") {
                        regDate = ev.optString("eventDate", "").take(10)
                        ageDays = runCatching {
                            ChronoUnit.DAYS.between(LocalDate.parse(regDate), LocalDate.now())
                        }.getOrNull()
                        break
                    }
                }
            }
            if (ageDays != null && ageDays < 30L) risk += 30

            val finalRisk = risk.coerceIn(0, 100)
            val riskLabel = when {
                finalRisk >= 70 -> "MALICIOUS / HIGH RISK"
                finalRisk >= 35 -> "CAUTION"
                else -> "SAFE"
            }

            val report = buildString {
                appendLine("=== 1. LOCAL NULLSHIELD ENGINE ===")
                appendLine("Domain: $domain (Root: $rootDomain)")
                appendLine("Verdict: ${local.action.name} (${local.elapsedMicros} µs)")
                appendLine("Rule: ${local.matchedDetail}")
                appendLine("Punycode (xn--): ${if (isPunycode) "YES (PHISHING RISK)" else "No"}")
                appendLine("Entropy (DGA): ${String.format(Locale.US, "%.2f", entropy)}")
                appendLine()
                appendLine("=== 2. LIVE MALWARE CROSS-CHECK ===")
                appendLine("Cloudflare Security (1.1.1.2): ${formatThreat(cfBlocked)}")
                appendLine("Quad9 Threat Intel (9.9.9.9):  ${formatThreat(q9Blocked)}")
                appendLine()
                appendLine("=== 3. DNS & CNAME CHAIN ===")
                appendLine("IPs: ${if (ips.isEmpty()) (firstIp ?: "None / Blocked") else ips.joinToString(", ")}")
                if (cnames.isNotEmpty()) {
                    appendLine("CNAMEs: ${cnames.joinToString(" -> ")}")
                    if (cnameBlocked) appendLine("WARNING: CNAME Cloaking detected!")
                }
                if (ipInfo != null) {
                    val conn = ipInfo.optJSONObject("connection")
                    val asn = conn?.optInt("asn", 0) ?: 0
                    val org = conn?.optString("org").orEmpty().ifBlank { conn?.optString("isp").orEmpty() }
                    val loc = listOf(ipInfo.optString("city"), ipInfo.optString("country")).filter { it.isNotBlank() }.joinToString(", ")
                    if (asn > 0) appendLine("ASN: AS$asn ($org)")
                    if (loc.isNotBlank()) appendLine("Geo: $loc")
                }
                appendLine()
                appendLine("=== 4. HTTPS / TLS & HEADERS ===")
                appendLine(tls)
                appendLine()
                appendLine("=== 5. DOMAIN AGE (RDAP) ===")
                if (regDate.isNotBlank()) {
                    val ageWarn = if (ageDays != null && ageDays < 30L) " [NEW DOMAIN WARNING!]" else ""
                    appendLine("Registered: $regDate (${ageDays ?: "?"} days old)$ageWarn")
                } else {
                    appendLine("RDAP registration date unavailable")
                }
            }.trim()

            AnalysisResult(domain, rootDomain, finalRisk, riskLabel, report)
        }
    }

    private fun formatThreat(blocked: Boolean?): String = when (blocked) {
        true -> "BLOCKED (MALICIOUS)"
        false -> "Clean"
        null -> "Unreachable"
    }

    private fun checkResolverBlocks(domain: String, dohUrl: String): Boolean? {
        val resolver = DnsUpstreamResolver()
        return try {
            val q = DnsCodec.buildSimpleQuery(domain, 1, txId = 0x6C12)
            val resp = resolver.resolve(q, UpstreamPreset("chk", "chk", "chk", DnsProtocol.DOH, dohUrl)) ?: return null
            val rcode = resp[3].toInt() and 0x0F
            if (rcode == 3) return true // NXDOMAIN
            // Check if answer is 0.0.0.0
            val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
            if (anCount == 0) return false
            // Quick scan for trailing 4 zero bytes in A record
            if (resp.size >= 4 && resp[resp.size - 4].toInt() == 0 && resp[resp.size - 3].toInt() == 0 &&
                resp[resp.size - 2].toInt() == 0 && resp[resp.size - 1].toInt() == 0
            ) return true
            false
        } catch (_: Exception) {
            null
        } finally {
            resolver.close()
        }
    }

    private fun probeHttpsAndTls(domain: String): String {
        return try {
            var currentUrl = "https://$domain"
            var redirects = 0
            var conn: HttpsURLConnection? = null
            while (redirects < 4) {
                conn = (URL(currentUrl).openConnection() as HttpsURLConnection).apply {
                    connectTimeout = 3500
                    readTimeout = 3500
                    instanceFollowRedirects = false
                    requestMethod = "HEAD"
                    setRequestProperty("User-Agent", "NullShield/3.6")
                }
                conn.connect()
                val code = conn.responseCode
                val loc = conn.getHeaderField("Location")
                if (code in 300..399 && !loc.isNullOrBlank() && loc.startsWith("https://")) {
                    redirects++
                    currentUrl = loc
                    conn.disconnect()
                } else {
                    break
                }
            }
            val active = conn ?: return "HTTPS probe failed"
            val code = active.responseCode
            val cert = runCatching { active.serverCertificates.firstOrNull() as? X509Certificate }.getOrNull()
            val issuer = cert?.issuerX500Principal?.name?.substringAfter("O=")?.substringBefore(",") ?: "Unknown"
            val expires = cert?.notAfter?.toString()?.take(16) ?: "?"
            val hsts = if (active.getHeaderField("Strict-Transport-Security") != null) "HSTS" else null
            val csp = if (active.getHeaderField("Content-Security-Policy") != null) "CSP" else null
            val xfo = if (active.getHeaderField("X-Frame-Options") != null) "XFO" else null
            val hdrs = listOfNotNull(hsts, csp, xfo).ifEmpty { listOf("None") }.joinToString(", ")
            active.disconnect()
            "HTTP $code · Redirects: $redirects\nTLS Issuer: $issuer (exp $expires)\nSec Headers: $hdrs"
        } catch (e: Exception) {
            "HTTPS unreachable (${e.javaClass.simpleName})"
        }
    }

    private fun fetchJson(urlStr: String, acceptDnsJson: Boolean): JSONObject? {
        return try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3500
                readTimeout = 3500
                instanceFollowRedirects = true
                setRequestProperty("Accept", if (acceptDnsJson) "application/dns-json" else "application/json")
                setRequestProperty("User-Agent", "NullShield/3.6")
            }
            if (conn.responseCode in 200..299) {
                JSONObject(conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() })
            } else null
        } catch (_: Exception) {
            null
        }
    }

    private fun computeEntropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (c in s) counts[c] = (counts[c] ?: 0) + 1
        val len = s.length.toDouble()
        val ln2 = ln(2.0)
        var ent = 0.0
        for (c in counts.values) {
            val p = c / len
            ent -= p * (ln(p) / ln2)
        }
        return ent
    }
}
