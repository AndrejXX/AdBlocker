package com.nullshield.dns.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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
import org.json.JSONArray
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
        val theme = AppThemeCatalog.resolveEffective(context, app.configStore.current)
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
                setStroke((1.5f * dp).toInt().coerceAtLeast(1), ColorUtils.setAlphaComponent(theme.accent, 185))
            }
        }

        val headerRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleTv = TextView(context).apply {
            text = "URL Intelligence & Forensics"
            textSize = 17.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val pillTv = TextView(context).apply {
            text = "FULL SCAN"
            textSize = 9.5f
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.accent)
            setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f
                setColor(theme.accentContainer)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.accent)
            }
        }
        headerRow.addView(titleTv)
        headerRow.addView(pillTv)
        root.addView(headerRow)

        val subTv = TextView(context).apply {
            text = "WHOIS / RDAP · GEOLOCATE · SAFETY · DNS · TLS · HEADERS"
            textSize = 9.5f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textSecondary)
            setPadding(0, (3 * dp).toInt(), 0, (10 * dp).toInt())
        }
        root.addView(subTv)

        val inputRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val etDomain = EditText(context).apply {
            hint = "Enter URL or domain (e.g. example.com)"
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
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        val btnAnalyze = TextView(context).apply {
            text = "SCAN"
            textSize = 12f
            typeface = Typeface.MONOSPACE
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
            setPadding(0, (14 * dp).toInt(), 0, (6 * dp).toInt())
        }
        root.addView(progress, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        val badgeVerdict = TextView(context).apply {
            visibility = View.GONE
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding((12 * dp).toInt(), (9 * dp).toInt(), (12 * dp).toInt(), (9 * dp).toInt())
        }
        root.addView(badgeVerdict, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = (10 * dp).toInt()
        })

        val reportCard = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val p = (12 * dp).toInt()
            setPadding(p, p, p, p)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 14f * dp
                setColor(theme.surface)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
            }
        }
        val tvReport = TextView(context).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(theme.textPrimary)
            setLineSpacing(2.5f * dp, 1.08f)
            setTextIsSelectable(true)
        }
        reportCard.addView(tvReport)

        val scroll = ScrollView(context).apply {
            visibility = View.GONE
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            addView(reportCard)
        }
        val maxScrollH = (context.resources.displayMetrics.heightPixels * 0.48f).toInt()
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, maxScrollH).apply {
            topMargin = (8 * dp).toInt()
        })

        val actionRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(0, (10 * dp).toInt(), 0, 0)
        }
        fun makeActionPill(label: String, color: Int): TextView = TextView(context).apply {
            text = label
            textSize = 10f
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(color)
            gravity = Gravity.CENTER
            setPadding((8 * dp).toInt(), (8 * dp).toInt(), (8 * dp).toInt(), (8 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 10f * dp
                setColor(ColorUtils.blendARGB(theme.surface, color, 0.16f))
                setStroke((1f * dp).toInt().coerceAtLeast(1), color)
            }
        }
        val btnAllow = makeActionPill("ALLOW", theme.accent)
        val btnBlock = makeActionPill("BLOCK *", theme.danger)
        val btnPin = makeActionPill("PIN", theme.warning)
        val btnCopy = makeActionPill("COPY", theme.info)
        val btnShare = makeActionPill("SHARE", theme.textPrimary)
        val pillLp = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = (4 * dp).toInt() }
        actionRow.addView(btnAllow, pillLp)
        actionRow.addView(btnBlock, pillLp)
        actionRow.addView(btnPin, pillLp)
        actionRow.addView(btnCopy, pillLp)
        actionRow.addView(btnShare, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(actionRow)

        val btnClose = TextView(context).apply {
            text = "Close"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(theme.textSecondary)
            gravity = Gravity.CENTER
            setPadding((20 * dp).toInt(), (9 * dp).toInt(), (20 * dp).toInt(), (9 * dp).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 12f * dp
                setColor(theme.surfaceVariant)
                setStroke((1f * dp).toInt().coerceAtLeast(1), theme.outline)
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
            val cleaned = raw.removePrefix("https://").removePrefix("http://")
                .substringBefore("/").substringBefore("?").substringBefore("#").substringBefore(":")
            val domain = ConfigStore.normalizeDomain(cleaned)
            if (domain == null) {
                Toast.makeText(context, "Enter a valid URL or domain (e.g. example.com)", Toast.LENGTH_SHORT).show()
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
            app.configStore.addWhitelist(r.domain, includeSubdomains = false, note = "Allowed from URL Intelligence")
            app.activityLog.reclassifyDomain(r.domain, DnsAction.ALLOWED, DnsReason.USER_WHITELIST, false)
            Toast.makeText(context, "Allowed: ${r.domain}", Toast.LENGTH_SHORT).show()
        }
        btnBlock.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            app.domainEngine.removeTemporaryAllow(r.rootDomain, includeSubdomains = true)
            app.configStore.addBlacklist(r.rootDomain, includeSubdomains = true, note = "Blocked from URL Intelligence")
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
            cm.setPrimaryClip(ClipData.newPlainText("url_intelligence", r.reportText))
            Toast.makeText(context, "Full report copied", Toast.LENGTH_SHORT).show()
        }
        btnShare.setOnClickListener {
            val r = lastResult ?: return@setOnClickListener
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "NullShield URL Intelligence · ${r.domain}")
                putExtra(Intent.EXTRA_TEXT, r.reportText)
            }
            runCatching { context.startActivity(Intent.createChooser(share, "Share URL Report")) }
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
        val isPinned = domain in app.configStore.current.watchlistDomains || rootDomain in app.configStore.current.watchlistDomains

        var risk = 0
        if (local.action == DnsAction.BLOCKED) risk += 40
        if (isPunycode) risk += 35
        if (entropy >= 3.7) risk += 15

        return kotlinx.coroutines.coroutineScope {
            val cfMalwareDef = async { checkResolverBlocks(domain, "https://security.cloudflare-dns.com/dns-query") }
            val quad9Def = async { checkResolverBlocks(domain, "https://dns.quad9.net/dns-query") }
            val dnsADef = async { fetchDnsJson(domain, "A") }
            val dnsAaaaDef = async { fetchDnsJson(domain, "AAAA") }
            val dnsMxDef = async { fetchDnsJson(domain, "MX") }
            val dnsNsDef = async { fetchDnsJson(domain, "NS") }
            val dnsTxtDef = async { fetchDnsJson(domain, "TXT") }
            val tlsDef = async { probeHttpsAndTls(domain) }
            val rdapDef = async { fetchJson("https://rdap.org/domain/$rootDomain", acceptDnsJson = false) }

            val cfBlocked = cfMalwareDef.await()
            val q9Blocked = quad9Def.await()
            val dnsA = dnsADef.await()
            val dnsAaaa = dnsAaaaDef.await()
            val dnsMx = dnsMxDef.await()
            val dnsNs = dnsNsDef.await()
            val dnsTxt = dnsTxtDef.await()
            val tls = tlsDef.await()
            val rdap = rdapDef.await()

            if (cfBlocked == true) risk += 45
            if (q9Blocked == true) risk += 45

            val ipsV4 = extractAnswers(dnsA, setOf(1))
            val ipsV6 = extractAnswers(dnsAaaa, setOf(28))
            val cnames = (extractAnswers(dnsA, setOf(5)) + extractAnswers(dnsAaaa, setOf(5))).distinct()
            val mxList = extractAnswers(dnsMx, setOf(15)).take(4)
            val nsList = extractAnswers(dnsNs, setOf(2)).take(4)
            val txtList = extractAnswers(dnsTxt, setOf(16)).take(4)

            val hasSpf = txtList.any { it.contains("v=spf1", ignoreCase = true) }
            val dmarcJson = async { fetchDnsJson("_dmarc.$rootDomain", "TXT") }.await()
            val dmarcList = extractAnswers(dmarcJson, setOf(16))
            val hasDmarc = dmarcList.any { it.contains("v=dmarc1", ignoreCase = true) }

            val firstIp = ipsV4.firstOrNull()
                ?: ipsV6.firstOrNull()
                ?: runCatching { InetAddress.getByName(domain).hostAddress }.getOrNull()
            val ipInfo = if (!firstIp.isNullOrBlank()) fetchJson("https://ipwho.is/$firstIp", acceptDnsJson = false) else null

            val cnameBlocked = cnames.any { app.domainEngine.evaluate(it).action == DnsAction.BLOCKED }
            if (cnameBlocked) risk += 25

            val hasPrivateIp = (ipsV4 + ipsV6).any { ip ->
                ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.") || ip == "::1"
            }
            if (hasPrivateIp) risk += 35

            // RDAP / WHOIS details
            var regDate = ""
            var expDate = ""
            var updDate = ""
            var ageDays: Long? = null
            val rdapStatus = mutableListOf<String>()
            val stArr = rdap?.optJSONArray("status")
            if (stArr != null) {
                for (i in 0 until minOf(stArr.length(), 4)) rdapStatus.add(stArr.optString(i))
            }
            val events = rdap?.optJSONArray("events")
            if (events != null) {
                for (i in 0 until events.length()) {
                    val ev = events.optJSONObject(i) ?: continue
                    val act = ev.optString("eventAction", "")
                    val dt = ev.optString("eventDate", "").take(10)
                    when (act) {
                        "registration" -> {
                            regDate = dt
                            ageDays = runCatching { ChronoUnit.DAYS.between(LocalDate.parse(dt), LocalDate.now()) }.getOrNull()
                        }
                        "expiration" -> expDate = dt
                        "last changed" -> updDate = dt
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
                appendLine("■ 1. SAFETY & LOCAL ENGINE")
                appendLine("  Domain:     $domain")
                appendLine("  Root (eTLD):$rootDomain")
                appendLine("  Local:      ${local.action.name} (${local.elapsedMicros} µs)")
                appendLine("  Rule:       ${local.matchedDetail}")
                appendLine("  Watchlist:  ${if (isPinned) "PINNED ★" else "No"}")
                appendLine("  Punycode:   ${if (isPunycode) "YES (xn-- risk)" else "No"}")
                appendLine("  Entropy:    ${String.format(Locale.US, "%.2f", entropy)} (DGA risk ${if (entropy >= 3.7) "HIGH" else "normal"})")
                appendLine("  CF 1.1.1.2: ${formatThreat(cfBlocked)}")
                appendLine("  Quad9 9.9.9:${formatThreat(q9Blocked)}")
                appendLine()
                appendLine("■ 2. GEOLOCATE, ASN & HOSTING")
                appendLine("  Primary IP: ${firstIp ?: "None / Blocked"}")
                if (ipInfo != null) {
                    val conn = ipInfo.optJSONObject("connection")
                    val asn = conn?.optInt("asn", 0) ?: 0
                    val org = conn?.optString("org").orEmpty().ifBlank { conn?.optString("isp").orEmpty() }
                    val country = ipInfo.optString("country", "")
                    val region = ipInfo.optString("region", "")
                    val city = ipInfo.optString("city", "")
                    val tz = ipInfo.optJSONObject("timezone")?.optString("id", "").orEmpty()
                    val lat = ipInfo.optDouble("latitude", Double.NaN)
                    val lon = ipInfo.optDouble("longitude", Double.NaN)
                    val sec = ipInfo.optJSONObject("security")
                    val proxy = sec?.optBoolean("proxy", false) ?: false
                    val vpnFlag = sec?.optBoolean("vpn", false) ?: false
                    val tor = sec?.optBoolean("tor", false) ?: false
                    val loc = listOf(city, region, country).filter { it.isNotBlank() }.joinToString(", ")
                    if (loc.isNotBlank()) appendLine("  Location:   $loc")
                    if (!lat.isNaN() && !lon.isNaN()) appendLine("  Coords:     ${String.format(Locale.US, "%.4f, %.4f", lat, lon)}")
                    if (asn > 0) appendLine("  ASN:        AS$asn")
                    if (org.isNotBlank()) appendLine("  Org/ISP:    $org")
                    if (tz.isNotBlank()) appendLine("  Timezone:   $tz")
                    appendLine("  Proxy/VPN:  proxy=$proxy, vpn=$vpnFlag, tor=$tor")
                }
                if (hasPrivateIp) appendLine("  ⚠ WARNING: Private/loopback IP in DNS response!")
                appendLine()
                appendLine("■ 3. WHOIS / RDAP REGISTRATION")
                if (regDate.isNotBlank()) {
                    val warn = if (ageDays != null && ageDays < 30L) " ⚠ <30 DAYS!" else ""
                    appendLine("  Created:    $regDate (${ageDays ?: "?"}d ago)$warn")
                }
                if (updDate.isNotBlank()) appendLine("  Updated:    $updDate")
                if (expDate.isNotBlank()) appendLine("  Expires:    $expDate")
                if (rdapStatus.isNotEmpty()) appendLine("  Status:     ${rdapStatus.joinToString(", ")}")
                if (regDate.isEmpty() && expDate.isEmpty() && rdapStatus.isEmpty()) appendLine("  RDAP data unavailable")
                appendLine()
                appendLine("■ 4. DNS RECORDS & EMAIL AUTH")
                appendLine("  A (IPv4):   ${if (ipsV4.isEmpty()) "-" else ipsV4.joinToString(", ")}")
                appendLine("  AAAA(IPv6): ${if (ipsV6.isEmpty()) "-" else ipsV6.joinToString(", ")}")
                if (cnames.isNotEmpty()) appendLine("  CNAME:      ${cnames.joinToString(" -> ")}${if (cnameBlocked) " ⚠ CLOAKED" else ""}")
                appendLine("  NS:         ${if (nsList.isEmpty()) "-" else nsList.joinToString(", ")}")
                appendLine("  MX:         ${if (mxList.isEmpty()) "-" else mxList.joinToString(", ")}")
                appendLine("  SPF/DMARC:  SPF=${if (hasSpf) "YES" else "NO"} · DMARC=${if (hasDmarc) "YES" else "NO"}")
                if (txtList.isNotEmpty()) appendLine("  TXT:        ${txtList.first().take(110)}")
                appendLine()
                appendLine("■ 5. HTTPS, TLS & SECURITY HEADERS")
                appendLine(tls)
            }.trim()

            AnalysisResult(domain, rootDomain, finalRisk, riskLabel, report)
        }
    }

    private fun extractAnswers(json: JSONObject?, types: Set<Int>): List<String> {
        val arr: JSONArray = json?.optJSONArray("Answer") ?: return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optInt("type", 0) in types) {
                val data = o.optString("data", "").trim().trim('"').trimEnd('.')
                if (data.isNotBlank() && data !in out) out.add(data)
            }
        }
        return out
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
            if (rcode == 3) return true
            val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
            if (anCount == 0) return false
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
            val chain = mutableListOf(domain)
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
                if (code in 300..399 && !loc.isNullOrBlank()) {
                    redirects++
                    val nextUrl = if (loc.startsWith("http")) loc else URL(URL(currentUrl), loc).toString()
                    chain.add(runCatching { URL(nextUrl).host }.getOrDefault(nextUrl))
                    if (nextUrl.startsWith("https://")) {
                        currentUrl = nextUrl
                        conn.disconnect()
                    } else {
                        conn.disconnect()
                        return "  HTTP $code · Redirects to non-HTTPS: $nextUrl"
                    }
                } else {
                    break
                }
            }
            val active = conn ?: return "  HTTPS probe failed"
            val code = active.responseCode
            val cert = runCatching { active.serverCertificates.firstOrNull() as? X509Certificate }.getOrNull()
            val issuer = cert?.issuerX500Principal?.name?.substringAfter("O=")?.substringBefore(",") ?: "Unknown"
            val subject = cert?.subjectX500Principal?.name?.substringAfter("CN=")?.substringBefore(",") ?: domain
            val expires = cert?.notAfter?.toString()?.take(16) ?: "?"
            val hsts = if (active.getHeaderField("Strict-Transport-Security") != null) "HSTS" else null
            val csp = if (active.getHeaderField("Content-Security-Policy") != null) "CSP" else null
            val xfo = if (active.getHeaderField("X-Frame-Options") != null) "XFO" else null
            val rp = if (active.getHeaderField("Referrer-Policy") != null) "RefPol" else null
            val hdrs = listOfNotNull(hsts, csp, xfo, rp).ifEmpty { listOf("None") }.joinToString(", ")
            active.disconnect()
            "  Status:     HTTP $code · Redirects: $redirects\n  Chain:      ${chain.joinToString(" -> ")}\n  TLS CN/CA:  $subject / $issuer\n  TLS Exp:    $expires\n  Headers:    $hdrs"
        } catch (e: Exception) {
            "  HTTPS unreachable (${e.javaClass.simpleName})"
        }
    }

    private fun fetchDnsJson(domain: String, type: String): JSONObject? {
        return fetchJson("https://cloudflare-dns.com/dns-query?name=$domain&type=$type", acceptDnsJson = true)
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
