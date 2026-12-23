package com.nullshield.dns.engine

import com.nullshield.dns.NullShieldApp
import com.nullshield.dns.data.ConfigStore
import com.nullshield.dns.data.DnsAction
import com.nullshield.dns.data.DnsProtocol
import com.nullshield.dns.data.UpstreamPreset
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.IDN
import java.net.InetAddress
import java.net.URL
import java.net.URLEncoder
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import kotlin.math.ln
import kotlin.math.min

enum class RiskSeverity { CRITICAL, WARN, INFO }

enum class RiskTier(val label: String) {
    SAFE("SAFE"),
    LOW("LOW RISK"),
    SUSPICIOUS("SUSPICIOUS"),
    HIGH("HIGH RISK"),
    CRITICAL("CRITICAL RISK")
}

data class RedFlag(
    val severity: RiskSeverity,
    val title: String,
    val detail: String,
    val tabIndex: Int // 0=Overview, 1=Phishing, 2=DNS&Mail, 3=Infra&WHOIS, 4=TLS&Web
)

data class ThreatEngineCheck(
    val engineName: String,
    val status: String, // CLEAN, BLOCKED, THREAT, UNREACHABLE
    val isFlagged: Boolean,
    val latencyMs: Long,
    val detail: String = ""
)

data class LookalikeMatch(
    val targetBrand: String,
    val targetDomain: String,
    val similarityPercent: Int,
    val technique: String,
    val highlightedSuspect: String
)

data class UrlAnatomy(
    val rawInput: String,
    val scheme: String,
    val userInfo: String,
    val subdomain: String,
    val rootLabel: String,
    val tld: String,
    val port: Int,
    val pathAndQuery: String,
    val subdomainDepth: Int,
    val isIpLiteral: Boolean,
    val isShortener: Boolean,
    val isAbusedFreeHost: Boolean,
    val abusedPlatformName: String,
    val isPunycode: Boolean,
    val unicodeDomain: String,
    val suspiciousKeywords: List<String>,
    val hasObfuscatedParams: Boolean
)

data class RedirectNode(
    val step: Int,
    val statusCode: Int,
    val host: String,
    val url: String,
    val isHttps: Boolean,
    val isBlockedLocally: Boolean
)

data class IpClusterInfo(
    val ip: String,
    val ptrHost: String,
    val country: String,
    val city: String,
    val asn: Int,
    val org: String,
    val isProxyOrVpn: Boolean,
    val isPrivate: Boolean,
    val infraType: String
)

data class SecurityCheckItem(
    val label: String,
    val statusText: String,
    val passed: Boolean,
    val warnOnly: Boolean = false
)

data class PublicReputationInfo(
    val trustpilotRating: Double? = null,
    val trustpilotReviewCount: Int = 0,
    val trustpilotStatus: String = "UNCHECKED", // VERIFIED, NO_PROFILE, UNAVAILABLE, UNCHECKED
    val trancoRank: Int? = null,
    val urlscanVerdict: String = "UNAVAILABLE", // CLEAN, MALICIOUS, NO_SCANS, UNAVAILABLE
    val urlscanTotalScans: Int = 0,
    val urlscanMaliciousCount: Int = 0,
    val urlscanLatencyMs: Long = 0L
)

data class SiteForensicsReport(
    val scannedAtMs: Long,
    val domain: String,
    val rootDomain: String,
    val activeProbeUsed: Boolean,
    val overallScore: Int,
    val riskTier: RiskTier,
    val phishingScore: Int,
    val malwareScore: Int,
    val trustInfraScore: Int,
    val redFlags: List<RedFlag>,
    val anatomy: UrlAnatomy,
    val lookalike: LookalikeMatch?,
    val entropy: Double,
    val localAction: String,
    val localRuleDetail: String,
    val localSourceName: String,
    val localLatencyMicros: Long,
    val threatMatrix: List<ThreatEngineCheck>,
    val urlhausTags: List<String>,
    val dnsGrade: String,
    val dnsChecks: List<SecurityCheckItem>,
    val aRecords: List<String>,
    val aaaaRecords: List<String>,
    val cnameChain: List<String>,
    val cnameCloaked: Boolean,
    val mxRecords: List<String>,
    val nsRecords: List<String>,
    val caaRecords: List<String>,
    val txtRecords: List<String>,
    val minTtlSec: Int,
    val dnssecValid: Boolean,
    val spfSummary: String,
    val dmarcSummary: String,
    val rdapCreated: String,
    val rdapUpdated: String,
    val rdapExpires: String,
    val domainAgeDays: Long?,
    val rdapRegistrar: String,
    val rdapStatuses: List<String>,
    val crtShFirstCertDate: String,
    val crtShCertCount: Int,
    val crtShSubdomains: List<String>,
    val ipClusters: List<IpClusterInfo>,
    val webGrade: String,
    val webHeaderChecks: List<SecurityCheckItem>,
    val redirectChain: List<RedirectNode>,
    val tlsProtocol: String,
    val tlsCipher: String,
    val tlsSubjectCn: String,
    val tlsIssuer: String,
    val tlsExpiresDays: Long?,
    val tlsSanCount: Int,
    val tlsSanSample: List<String>,
    val serverBanner: String,
    val hasRobotsTxt: Boolean?,
    val hasSecurityTxt: Boolean?,
    val htmlTitle: String,
    val htmlTitleBrandMismatch: String,
    val htmlHasPasswordForm: Boolean,
    val htmlHasCardForm: Boolean,
    val htmlExfilTargets: List<String>,
    val diffNotes: List<String> = emptyList(),
    val scanDurationMs: Long = 0L,
    val reputation: PublicReputationInfo = PublicReputationInfo()
) {
    val safetyScore: Int
        get() = (100 - overallScore).coerceIn(0, 100)

    fun alertCountForTab(tabIndex: Int): Int {
        return redFlags.count { it.tabIndex == tabIndex && it.severity != RiskSeverity.INFO }
    }

    fun toMarkdownReport(): String = buildString {
        appendLine("# NullShield Site Forensics Report")
        appendLine("- Target: `$domain` (root: `$rootDomain`)")
        appendLine("- Mode: ${if (activeProbeUsed) "ACTIVE PROBE" else "STEALTH (0 packets to target)"}")
        appendLine("- Safety Score: **$safetyScore/100 (${riskTier.label})** · Risk: $overallScore%")
        appendLine("- Sub-Scores: Phishing $phishingScore% | Malware $malwareScore% | Trust & Infra $trustInfraScore%")
        appendLine()
        if (redFlags.isNotEmpty()) {
            appendLine("## Red Flags")
            redFlags.forEach { appendLine("- [${it.severity.name}] ${it.title}: ${it.detail}") }
            appendLine()
        }
        appendLine("## Public Reputation & Popularity")
        val tpTxt = when {
            reputation.trustpilotRating != null -> "${String.format(Locale.US, "%.1f", reputation.trustpilotRating)} / 5.0 (${reputation.trustpilotReviewCount} reviews)"
            reputation.trustpilotStatus == "NO_PROFILE" -> "No Trustpilot profile found"
            else -> "Unavailable (check manually)"
        }
        appendLine("- Trustpilot: $tpTxt (https://www.trustpilot.com/review/$rootDomain)")
        appendLine("- Tranco Global Rank: ${reputation.trancoRank?.let { "#$it Worldwide" } ?: "Unranked (Outside Top 1M)"}")
        val usTxt = when (reputation.urlscanVerdict) {
            "MALICIOUS" -> "FLAGGED (${reputation.urlscanMaliciousCount} malicious / ${reputation.urlscanTotalScans} scans)"
            "CLEAN" -> "CLEAN (0 malicious / ${reputation.urlscanTotalScans} scans)"
            "NO_SCANS" -> "No public scans yet"
            else -> "Unavailable"
        }
        appendLine("- Community (urlscan.io): $usTxt")
        appendLine("- Quick Verify: https://www.scamadviser.com/check-website/$rootDomain | https://www.virustotal.com/gui/domain/$rootDomain")
        appendLine()
        appendLine("## Threat Intelligence")
        threatMatrix.forEach { appendLine("- ${it.engineName}: ${it.status} (${it.latencyMs}ms) ${it.detail}".trim()) }
        if (urlhausTags.isNotEmpty()) appendLine("- URLhaus tags: ${urlhausTags.joinToString(", ")}")
        appendLine()
        appendLine("## Phishing & Lookalike")
        if (lookalike != null) {
            appendLine("- Lookalike Match: ${lookalike.targetBrand} (${lookalike.targetDomain}) — ${lookalike.similarityPercent}% (${lookalike.technique})")
        } else {
            appendLine("- Lookalike Match: None detected")
        }
        appendLine("- Punycode: ${if (anatomy.isPunycode) "YES (${anatomy.unicodeDomain})" else "No"}")
        appendLine("- Shannon Entropy: ${String.format(Locale.US, "%.2f", entropy)}")
        if (anatomy.isAbusedFreeHost) appendLine("- Free Hosting Platform: ${anatomy.abusedPlatformName}")
        if (anatomy.suspiciousKeywords.isNotEmpty()) appendLine("- Suspicious URL Keywords: ${anatomy.suspiciousKeywords.joinToString(", ")}")
        appendLine()
        appendLine("## DNS & Email Auth (Grade: $dnsGrade)")
        appendLine("- DNSSEC: ${if (dnssecValid) "SIGNED (AD)" else "UNSIGNED"}")
        appendLine("- SPF: $spfSummary")
        appendLine("- DMARC: $dmarcSummary")
        appendLine("- A: ${aRecords.ifEmpty { listOf("-") }.joinToString(", ")}")
        appendLine("- AAAA: ${aaaaRecords.ifEmpty { listOf("-") }.joinToString(", ")}")
        if (cnameChain.isNotEmpty()) appendLine("- CNAME: ${cnameChain.joinToString(" -> ")}${if (cnameCloaked) " [CLOAKED]" else ""}")
        appendLine("- NS: ${nsRecords.ifEmpty { listOf("-") }.joinToString(", ")}")
        appendLine("- MX: ${mxRecords.ifEmpty { listOf("-") }.joinToString(", ")}")
        appendLine("- CAA: ${caaRecords.ifEmpty { listOf("Missing") }.joinToString(", ")}")
        appendLine()
        appendLine("## WHOIS / RDAP & Infrastructure")
        appendLine("- Created: ${rdapCreated.ifBlank { "Unknown" }} (${domainAgeDays?.let { "${it}d old" } ?: "age unknown"})")
        appendLine("- Updated: ${rdapUpdated.ifBlank { "-" }} | Expires: ${rdapExpires.ifBlank { "-" }}")
        if (rdapRegistrar.isNotBlank()) appendLine("- Registrar: $rdapRegistrar")
        if (crtShFirstCertDate.isNotBlank()) appendLine("- crt.sh First Cert: $crtShFirstCertDate ($crtShCertCount certs total)")
        ipClusters.forEach { ip ->
            appendLine("- IP ${ip.ip}: AS${ip.asn} ${ip.org} (${ip.city}, ${ip.country}) [${ip.infraType}]")
        }
        if (activeProbeUsed) {
            appendLine()
            appendLine("## TLS, Headers & Web (Grade: $webGrade)")
            appendLine("- TLS: $tlsProtocol ($tlsCipher) | Issuer: $tlsIssuer | Exp: ${tlsExpiresDays?.let { "${it}d" } ?: "?"} | SANs: $tlsSanCount")
            if (htmlTitle.isNotBlank()) appendLine("- Page Title: $htmlTitle")
            if (htmlTitleBrandMismatch.isNotBlank()) appendLine("- Title Brand Mismatch: $htmlTitleBrandMismatch")
            appendLine("- Sensitive Forms: password=$htmlHasPasswordForm, card/bank=$htmlHasCardForm")
            if (htmlExfilTargets.isNotEmpty()) appendLine("- Exfiltration Targets: ${htmlExfilTargets.joinToString(", ")}")
            if (redirectChain.isNotEmpty()) {
                appendLine("- Redirects: " + redirectChain.joinToString(" -> ") { "[${it.statusCode}] ${it.host}" })
            }
        }
    }.trim()

    fun toJsonObject(): JSONObject {
        val o = JSONObject()
        o.put("scannedAtMs", scannedAtMs)
        o.put("domain", domain)
        o.put("rootDomain", rootDomain)
        o.put("activeProbeUsed", activeProbeUsed)
        o.put("overallScore", overallScore)
        o.put("riskTier", riskTier.name)
        o.put("phishingScore", phishingScore)
        o.put("malwareScore", malwareScore)
        o.put("trustInfraScore", trustInfraScore)
        o.put("entropy", entropy)
        o.put("localAction", localAction)
        o.put("localRuleDetail", localRuleDetail)
        o.put("localSourceName", localSourceName)
        o.put("localLatencyMicros", localLatencyMicros)
        o.put("dnsGrade", dnsGrade)
        o.put("dnssecValid", dnssecValid)
        o.put("spfSummary", spfSummary)
        o.put("dmarcSummary", dmarcSummary)
        o.put("minTtlSec", minTtlSec)
        o.put("cnameCloaked", cnameCloaked)
        o.put("rdapCreated", rdapCreated)
        o.put("rdapUpdated", rdapUpdated)
        o.put("rdapExpires", rdapExpires)
        o.put("domainAgeDays", domainAgeDays ?: -1L)
        o.put("rdapRegistrar", rdapRegistrar)
        o.put("crtShFirstCertDate", crtShFirstCertDate)
        o.put("crtShCertCount", crtShCertCount)
        o.put("webGrade", webGrade)
        o.put("tlsProtocol", tlsProtocol)
        o.put("tlsCipher", tlsCipher)
        o.put("tlsSubjectCn", tlsSubjectCn)
        o.put("tlsIssuer", tlsIssuer)
        o.put("tlsExpiresDays", tlsExpiresDays ?: -9999L)
        o.put("tlsSanCount", tlsSanCount)
        o.put("serverBanner", serverBanner)
        o.put("htmlTitle", htmlTitle)
        o.put("htmlTitleBrandMismatch", htmlTitleBrandMismatch)
        o.put("htmlHasPasswordForm", htmlHasPasswordForm)
        o.put("htmlHasCardForm", htmlHasCardForm)

        o.put("aRecords", JSONArray(aRecords))
        o.put("aaaaRecords", JSONArray(aaaaRecords))
        o.put("cnameChain", JSONArray(cnameChain))
        o.put("mxRecords", JSONArray(mxRecords))
        o.put("nsRecords", JSONArray(nsRecords))
        o.put("caaRecords", JSONArray(caaRecords))
        o.put("txtRecords", JSONArray(txtRecords))
        o.put("rdapStatuses", JSONArray(rdapStatuses))
        o.put("crtShSubdomains", JSONArray(crtShSubdomains))
        o.put("urlhausTags", JSONArray(urlhausTags))
        o.put("tlsSanSample", JSONArray(tlsSanSample))
        o.put("htmlExfilTargets", JSONArray(htmlExfilTargets))

        val rfArr = JSONArray()
        redFlags.forEach { rf ->
            rfArr.put(JSONObject().apply {
                put("sev", rf.severity.name); put("t", rf.title); put("d", rf.detail); put("tab", rf.tabIndex)
            })
        }
        o.put("redFlags", rfArr)

        val tmArr = JSONArray()
        threatMatrix.forEach { t ->
            tmArr.put(JSONObject().apply {
                put("n", t.engineName); put("s", t.status); put("f", t.isFlagged); put("ms", t.latencyMs); put("d", t.detail)
            })
        }
        o.put("threatMatrix", tmArr)

        val dcArr = JSONArray()
        dnsChecks.forEach { c ->
            dcArr.put(JSONObject().apply { put("l", c.label); put("s", c.statusText); put("p", c.passed); put("w", c.warnOnly) })
        }
        o.put("dnsChecks", dcArr)

        val wcArr = JSONArray()
        webHeaderChecks.forEach { c ->
            wcArr.put(JSONObject().apply { put("l", c.label); put("s", c.statusText); put("p", c.passed); put("w", c.warnOnly) })
        }
        o.put("webHeaderChecks", wcArr)

        val ipArr = JSONArray()
        ipClusters.forEach { ip ->
            ipArr.put(JSONObject().apply {
                put("ip", ip.ip); put("ptr", ip.ptrHost); put("co", ip.country); put("ci", ip.city)
                put("asn", ip.asn); put("org", ip.org); put("pv", ip.isProxyOrVpn); put("pr", ip.isPrivate); put("ty", ip.infraType)
            })
        }
        o.put("ipClusters", ipArr)

        val rdArr = JSONArray()
        redirectChain.forEach { r ->
            rdArr.put(JSONObject().apply {
                put("st", r.step); put("c", r.statusCode); put("h", r.host); put("u", r.url); put("hs", r.isHttps); put("bl", r.isBlockedLocally)
            })
        }
        o.put("redirectChain", rdArr)

        o.put("anatomy", JSONObject().apply {
            put("raw", anatomy.rawInput); put("sch", anatomy.scheme); put("ui", anatomy.userInfo)
            put("sub", anatomy.subdomain); put("rl", anatomy.rootLabel); put("tld", anatomy.tld)
            put("port", anatomy.port); put("pq", anatomy.pathAndQuery); put("sd", anatomy.subdomainDepth)
            put("ipl", anatomy.isIpLiteral); put("sh", anatomy.isShortener); put("af", anatomy.isAbusedFreeHost)
            put("apn", anatomy.abusedPlatformName); put("pn", anatomy.isPunycode); put("uni", anatomy.unicodeDomain)
            put("kw", JSONArray(anatomy.suspiciousKeywords)); put("obf", anatomy.hasObfuscatedParams)
        })

        lookalike?.let { lk ->
            o.put("lookalike", JSONObject().apply {
                put("b", lk.targetBrand); put("d", lk.targetDomain); put("sim", lk.similarityPercent)
                put("tech", lk.technique); put("hi", lk.highlightedSuspect)
            })
        }
        o.put("scanDurationMs", scanDurationMs)
        o.put("reputation", JSONObject().apply {
            put("tpRating", reputation.trustpilotRating ?: -1.0)
            put("tpCount", reputation.trustpilotReviewCount)
            put("tpStatus", reputation.trustpilotStatus)
            put("trancoRank", reputation.trancoRank ?: -1)
            put("usVerdict", reputation.urlscanVerdict)
            put("usTotal", reputation.urlscanTotalScans)
            put("usMal", reputation.urlscanMaliciousCount)
            put("usMs", reputation.urlscanLatencyMs)
        })
        return o
    }

    companion object {
        private fun readStrList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            return List(arr.length()) { arr.optString(it, "") }.filter { it.isNotEmpty() }
        }

        fun fromJsonObject(o: JSONObject): SiteForensicsReport {
            val rfList = mutableListOf<RedFlag>()
            o.optJSONArray("redFlags")?.let { a ->
                for (i in 0 until a.length()) {
                    val x = a.optJSONObject(i) ?: continue
                    rfList.add(RedFlag(
                        runCatching { RiskSeverity.valueOf(x.optString("sev", "INFO")) }.getOrDefault(RiskSeverity.INFO),
                        x.optString("t"), x.optString("d"), x.optInt("tab", 0)
                    ))
                }
            }
            val tmList = mutableListOf<ThreatEngineCheck>()
            o.optJSONArray("threatMatrix")?.let { a ->
                for (i in 0 until a.length()) {
                    val x = a.optJSONObject(i) ?: continue
                    tmList.add(ThreatEngineCheck(x.optString("n"), x.optString("s"), x.optBoolean("f"), x.optLong("ms"), x.optString("d")))
                }
            }
            fun readChecks(key: String): List<SecurityCheckItem> {
                val res = mutableListOf<SecurityCheckItem>()
                o.optJSONArray(key)?.let { a ->
                    for (i in 0 until a.length()) {
                        val x = a.optJSONObject(i) ?: continue
                        res.add(SecurityCheckItem(x.optString("l"), x.optString("s"), x.optBoolean("p"), x.optBoolean("w")))
                    }
                }
                return res
            }
            val ipList = mutableListOf<IpClusterInfo>()
            o.optJSONArray("ipClusters")?.let { a ->
                for (i in 0 until a.length()) {
                    val x = a.optJSONObject(i) ?: continue
                    ipList.add(IpClusterInfo(x.optString("ip"), x.optString("ptr"), x.optString("co"), x.optString("ci"), x.optInt("asn"), x.optString("org"), x.optBoolean("pv"), x.optBoolean("pr"), x.optString("ty")))
                }
            }
            val rdList = mutableListOf<RedirectNode>()
            o.optJSONArray("redirectChain")?.let { a ->
                for (i in 0 until a.length()) {
                    val x = a.optJSONObject(i) ?: continue
                    rdList.add(RedirectNode(x.optInt("st"), x.optInt("c"), x.optString("h"), x.optString("u"), x.optBoolean("hs"), x.optBoolean("bl")))
                }
            }
            val an = o.optJSONObject("anatomy")
            val anatomy = UrlAnatomy(
                rawInput = an?.optString("raw") ?: o.optString("domain"),
                scheme = an?.optString("sch") ?: "https",
                userInfo = an?.optString("ui") ?: "",
                subdomain = an?.optString("sub") ?: "",
                rootLabel = an?.optString("rl") ?: "",
                tld = an?.optString("tld") ?: "",
                port = an?.optInt("port", -1) ?: -1,
                pathAndQuery = an?.optString("pq") ?: "",
                subdomainDepth = an?.optInt("sd", 0) ?: 0,
                isIpLiteral = an?.optBoolean("ipl", false) ?: false,
                isShortener = an?.optBoolean("sh", false) ?: false,
                isAbusedFreeHost = an?.optBoolean("af", false) ?: false,
                abusedPlatformName = an?.optString("apn") ?: "",
                isPunycode = an?.optBoolean("pn", false) ?: false,
                unicodeDomain = an?.optString("uni") ?: o.optString("domain"),
                suspiciousKeywords = readStrList(an?.optJSONArray("kw")),
                hasObfuscatedParams = an?.optBoolean("obf", false) ?: false
            )
            val lk = o.optJSONObject("lookalike")?.let {
                LookalikeMatch(it.optString("b"), it.optString("d"), it.optInt("sim"), it.optString("tech"), it.optString("hi"))
            }
            val ageVal = o.optLong("domainAgeDays", -1L).let { if (it < 0L) null else it }
            val expVal = o.optLong("tlsExpiresDays", -9999L).let { if (it == -9999L) null else it }
            return SiteForensicsReport(
                scannedAtMs = o.optLong("scannedAtMs"),
                domain = o.optString("domain"),
                rootDomain = o.optString("rootDomain"),
                activeProbeUsed = o.optBoolean("activeProbeUsed"),
                overallScore = o.optInt("overallScore"),
                riskTier = runCatching { RiskTier.valueOf(o.optString("riskTier", "SAFE")) }.getOrDefault(RiskTier.SAFE),
                phishingScore = o.optInt("phishingScore"),
                malwareScore = o.optInt("malwareScore"),
                trustInfraScore = o.optInt("trustInfraScore"),
                redFlags = rfList,
                anatomy = anatomy,
                lookalike = lk,
                entropy = o.optDouble("entropy", 0.0),
                localAction = o.optString("localAction", "ALLOWED"),
                localRuleDetail = o.optString("localRuleDetail"),
                localSourceName = o.optString("localSourceName"),
                localLatencyMicros = o.optLong("localLatencyMicros"),
                threatMatrix = tmList,
                urlhausTags = readStrList(o.optJSONArray("urlhausTags")),
                dnsGrade = o.optString("dnsGrade", "-"),
                dnsChecks = readChecks("dnsChecks"),
                aRecords = readStrList(o.optJSONArray("aRecords")),
                aaaaRecords = readStrList(o.optJSONArray("aaaaRecords")),
                cnameChain = readStrList(o.optJSONArray("cnameChain")),
                cnameCloaked = o.optBoolean("cnameCloaked"),
                mxRecords = readStrList(o.optJSONArray("mxRecords")),
                nsRecords = readStrList(o.optJSONArray("nsRecords")),
                caaRecords = readStrList(o.optJSONArray("caaRecords")),
                txtRecords = readStrList(o.optJSONArray("txtRecords")),
                minTtlSec = o.optInt("minTtlSec", -1),
                dnssecValid = o.optBoolean("dnssecValid"),
                spfSummary = o.optString("spfSummary"),
                dmarcSummary = o.optString("dmarcSummary"),
                rdapCreated = o.optString("rdapCreated"),
                rdapUpdated = o.optString("rdapUpdated"),
                rdapExpires = o.optString("rdapExpires"),
                domainAgeDays = ageVal,
                rdapRegistrar = o.optString("rdapRegistrar"),
                rdapStatuses = readStrList(o.optJSONArray("rdapStatuses")),
                crtShFirstCertDate = o.optString("crtShFirstCertDate"),
                crtShCertCount = o.optInt("crtShCertCount"),
                crtShSubdomains = readStrList(o.optJSONArray("crtShSubdomains")),
                ipClusters = ipList,
                webGrade = o.optString("webGrade", "-"),
                webHeaderChecks = readChecks("webHeaderChecks"),
                redirectChain = rdList,
                tlsProtocol = o.optString("tlsProtocol"),
                tlsCipher = o.optString("tlsCipher"),
                tlsSubjectCn = o.optString("tlsSubjectCn"),
                tlsIssuer = o.optString("tlsIssuer"),
                tlsExpiresDays = expVal,
                tlsSanCount = o.optInt("tlsSanCount"),
                tlsSanSample = readStrList(o.optJSONArray("tlsSanSample")),
                serverBanner = o.optString("serverBanner"),
                hasRobotsTxt = null,
                hasSecurityTxt = null,
                htmlTitle = o.optString("htmlTitle"),
                htmlTitleBrandMismatch = o.optString("htmlTitleBrandMismatch"),
                htmlHasPasswordForm = o.optBoolean("htmlHasPasswordForm"),
                htmlHasCardForm = o.optBoolean("htmlHasCardForm"),
                htmlExfilTargets = readStrList(o.optJSONArray("htmlExfilTargets")),
                scanDurationMs = o.optLong("scanDurationMs", 0L),
                reputation = o.optJSONObject("reputation")?.let { rep ->
                    val rVal = rep.optDouble("tpRating", -1.0)
                    val trVal = rep.optInt("trancoRank", -1)
                    PublicReputationInfo(
                        trustpilotRating = if (rVal > 0.0) rVal else null,
                        trustpilotReviewCount = rep.optInt("tpCount", 0),
                        trustpilotStatus = rep.optString("tpStatus", "UNCHECKED"),
                        trancoRank = if (trVal > 0) trVal else null,
                        urlscanVerdict = rep.optString("usVerdict", "UNAVAILABLE"),
                        urlscanTotalScans = rep.optInt("usTotal", 0),
                        urlscanMaliciousCount = rep.optInt("usMal", 0),
                        urlscanLatencyMs = rep.optLong("usMs", 0L)
                    )
                } ?: PublicReputationInfo()
            )
        }
    }
}

object SiteForensicsEngine {

    private data class ProtectedBrand(
        val displayName: String,
        val officialDomains: List<String>,
        val tokens: List<String>
    ) {
        val primaryDomain: String get() = officialDomains.first()

        fun matchesOfficialDomain(domain: String, rootDomain: String): Boolean {
            return officialDomains.any { off ->
                rootDomain == off || domain == off || domain.endsWith(".$off")
            }
        }
    }

    private val PROTECTED_BRANDS = listOf(
        // HR / EU Banks, Postal, Telecom, Gov & Marketplaces
        ProtectedBrand("Hrvatska pošta", listOf("posta.hr"), listOf("posta", "hrvatskaposta", "hp-paket", "eposta")),
        ProtectedBrand("HP / Hrvatska pošta", listOf("hp.hr", "posta.hr"), listOf("hp-dostava", "hp-paket")),
        ProtectedBrand("DPD Croatia", listOf("dpd.hr", "dpd.com", "dpdgroup.com"), listOf("dpd")),
        ProtectedBrand("GLS Croatia", listOf("gls-croatia.com", "gls-group.eu", "gls-group.com"), listOf("gls")),
        ProtectedBrand("DHL Express", listOf("dhl.com", "dhl.hr", "dhl.de"), listOf("dhl")),
        ProtectedBrand("Overseas Express", listOf("overseas.hr"), listOf("overseas")),
        ProtectedBrand("Zagrebačka banka", listOf("zaba.hr"), listOf("zaba", "ezaba", "mzaba")),
        ProtectedBrand("PBZ Banka", listOf("pbz.hr", "pbzcard.hr"), listOf("pbz", "pbz365")),
        ProtectedBrand("Erste Bank", listOf("erstebank.hr", "erstebank.at", "sparkasse.at"), listOf("erste", "george")),
        ProtectedBrand("OTP Banka", listOf("otpbanka.hr", "otpbank.hu"), listOf("otpbanka", "otpbank")),
        ProtectedBrand("Raiffeisen RBA", listOf("rba.hr", "raiffeisen.at"), listOf("rba", "raiffeisen")),
        ProtectedBrand("HPB Banka", listOf("hpb.hr"), listOf("hpb", "supersmart")),
        ProtectedBrand("FINA", listOf("fina.hr"), listOf("fina")),
        ProtectedBrand("e-Porezna / Gov", listOf("porezna-uprava.hr"), listOf("porezna", "eporezna")),
        ProtectedBrand("e-Građani", listOf("gov.hr"), listOf("egradjani", "e-gradjani", "govhr")),
        ProtectedBrand("Njuškalo", listOf("njuskalo.hr"), listOf("njuskalo")),
        ProtectedBrand("KEKS Pay", listOf("kekspay.hr"), listOf("kekspay", "keks")),
        ProtectedBrand("Hrvatski Telekom", listOf("hrvatskitelekom.hr", "ht.hr", "t.ht.hr"), listOf("hrvatskitelekom", "t-com", "mojtelekom")),
        ProtectedBrand("A1 Hrvatska", listOf("a1.hr", "a1.net"), listOf("a1hr", "moja1")),
        ProtectedBrand("Revolut", listOf("revolut.com", "revolut.codes"), listOf("revolut")),
        // Global High-Value Targets & Messaging / Cloud Infrastructure
        ProtectedBrand("PayPal", listOf("paypal.com", "paypalobjects.com", "paypal.me"), listOf("paypal")),
        ProtectedBrand(
            "Apple / iCloud",
            listOf(
                "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
                "aaplimg.com", "apple-dns.net", "apple-cloudkit.com", "me.com"
            ),
            listOf("apple", "icloud", "appleid")
        ),
        ProtectedBrand(
            "Google",
            listOf(
                "google.com", "googleapis.com", "googlebot.com", "googlevideo.com",
                "googleusercontent.com", "gstatic.com", "gmail.com", "googlemail.com",
                "youtube.com", "youtu.be", "ytimg.com", "youtube-nocookie.com",
                "youtubekids.com", "youtubeeducation.com", "ggpht.com",
                "g.co", "goo.gl", "1e100.net", "gvt1.com", "gvt2.com", "gvt3.com",
                "android.com", "chromium.org", "withgoogle.com", "recaptcha.net",
                "googletagmanager.com", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
                "google.hr", "google.de", "google.at", "google.si", "google.eu",
                "google.co.uk", "google.fr", "google.it", "google.es", "google.pl"
            ),
            listOf("google", "gmail", "youtube")
        ),
        ProtectedBrand(
            "Microsoft",
            listOf(
                "microsoft.com", "outlook.com", "live.com", "hotmail.com",
                "office.com", "office365.com", "onedrive.com", "sharepoint.com",
                "msftncsi.com", "msedge.net", "msauth.net", "windows.com",
                "windows.net", "windowsupdate.com", "azure.com", "azureedge.net",
                "skype.com", "bing.com", "msn.com", "xbox.com", "microsoftonline.com"
            ),
            listOf("microsoft", "office365", "outlook", "onedrive")
        ),
        ProtectedBrand(
            "Amazon",
            listOf(
                "amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com",
                "amzn.to", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it", "amazon.es"
            ),
            listOf("amazon")
        ),
        ProtectedBrand(
            "Netflix",
            listOf("netflix.com", "nflxvideo.net", "nflxext.com", "nflximg.net", "nflxso.net"),
            listOf("netflix")
        ),
        ProtectedBrand(
            "WhatsApp",
            listOf("whatsapp.com", "whatsapp.net", "wa.me"),
            listOf("whatsapp")
        ),
        ProtectedBrand(
            "Viber",
            listOf("viber.com", "v-cdn.net", "vb.me"),
            listOf("viber")
        ),
        ProtectedBrand(
            "Meta / Instagram",
            listOf(
                "facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com",
                "fb.com", "fb.me", "instagram.com", "cdninstagram.com",
                "meta.com", "messenger.com", "threads.net"
            ),
            listOf("instagram", "facebook")
        ),
        ProtectedBrand("Binance", listOf("binance.com", "bnbstatic.com"), listOf("binance")),
        ProtectedBrand("Coinbase", listOf("coinbase.com"), listOf("coinbase")),
        ProtectedBrand(
            "Steam",
            listOf("steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "valve.net"),
            listOf("steamcommunity", "steampowered")
        )
    )

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly",
        "rebrand.ly", "shorturl.at", "goo.gl", "t.ly", "tiny.cc", "lnkd.in", "buff.ly"
    )

    private val ABUSED_PLATFORMS = mapOf(
        "pages.dev" to "Cloudflare Pages",
        "workers.dev" to "Cloudflare Workers",
        "trycloudflare.com" to "Cloudflare Quick Tunnel",
        "vercel.app" to "Vercel Free App",
        "netlify.app" to "Netlify Free App",
        "web.app" to "Firebase Hosting",
        "firebaseapp.com" to "Firebase Hosting",
        "sites.google.com" to "Google Sites",
        "ngrok-free.app" to "Ngrok Tunnel",
        "ngrok.io" to "Ngrok Tunnel",
        "duckdns.org" to "DuckDNS Dynamic DNS",
        "github.io" to "GitHub Pages",
        "glitch.me" to "Glitch App",
        "000webhostapp.com" to "000webhost Free",
        "weebly.com" to "Weebly Free",
        "blogspot.com" to "Blogspot"
    )

    private val RISKY_TLDS = setOf(
        "top", "xyz", "click", "zip", "mov", "gq", "tk", "ml", "cf", "ga",
        "icu", "buzz", "work", "cfd", "sbs", "rest", "loan", "shop", "vip", "cyou", "xin", "monster"
    )

    private val CDN_HOST_HINTS = listOf(
        "cdn", "assets", "static", "media", "img", "images", "video", "edge",
        "akamai", "cloudfront", "fastly", "cloudflare", "b-cdn", "bunny",
        "jsdelivr", "unpkg", "gstatic", "fbcdn", "twimg", "ytimg", "v-cdn", "datacamp"
    )

    private val URL_EXTRACT_REGEX = Regex("""https?://[^\s<>"'()]+""", RegexOption.IGNORE_CASE)
    private val HOST_EXTRACT_REGEX = Regex("""\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(/[^\s]*)?""")
    private val IPV4_LITERAL_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val BASE64_OBF_REGEX = Regex("""[A-Za-z0-9+/]{36,}={0,2}""")
    private val HTML_TITLE_REGEX: Regex = Regex("""<title[^>]*>(.*?)</title>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val WHITESPACE_REGEX = Regex("""\s+""")
    private val HTML_PWD_REGEX = Regex("""type\s*=\s*["']?password["']?""")
    private val HTML_CARD_REGEX = Regex("""(card.?number|cc-number|cvv|cvc|iban|expir|broj.?kartice|sigurnosni.?kod)""")
    private val HTML_FORM_ACTION_REGEX: Regex = Regex("""<form[^>]+action\s*=\s*["'](https?://[^"']+)["']""", RegexOption.IGNORE_CASE)

    private val SUSPICIOUS_PATH_KEYWORDS = listOf(
        "verify", "verifikacija", "paket", "dostava", "carina", "naknada", "placanje", "racun",
        "potvrda", "unlock", "suspend", "wallet", "kyc", "signin", "login", "secure", "update-card",
        "billing", "invoice", "faktura", "refund", "povrat", "iban", "cvv", "otp"
    )

    fun extractFirstUrlFromSharedText(sharedText: String): String {
        val trimmed = sharedText.trim()
        URL_EXTRACT_REGEX.find(trimmed)?.let { return it.value.trimEnd('.', ',', ';', '!', '?') }
        HOST_EXTRACT_REGEX.find(trimmed)?.let { return it.value.trimEnd('.', ',', ';', '!', '?') }
        return trimmed
    }

    fun quickRiskHint(domain: String): String? {
        val norm = ConfigStore.normalizeDomain(domain) ?: return null
        val root = DomainEngine.extractRootDomain(norm).ifBlank { norm }
        if (norm.startsWith("xn--") || norm.contains(".xn--")) return "PUNYCODE"
        if (detectLookalike(norm, root) != null) return "LOOKALIKE"
        val tld = root.substringAfterLast('.', "")
        if (tld in RISKY_TLDS) return "RISKY .$tld"
        return null
    }

    fun computeDiff(previous: SiteForensicsReport, current: SiteForensicsReport): List<String> {
        val diffs = mutableListOf<String>()
        if (previous.safetyScore != current.safetyScore) {
            val delta = current.safetyScore - previous.safetyScore
            val sign = if (delta > 0) "+" else ""
            diffs.add("Safety score changed: ${previous.safetyScore} -> ${current.safetyScore} ($sign$delta)")
        }
        if (previous.aRecords.toSet() != current.aRecords.toSet()) {
            diffs.add("IPv4 changed: ${previous.aRecords.joinToString(",")} -> ${current.aRecords.joinToString(",")}")
        }
        if (previous.nsRecords.toSet() != current.nsRecords.toSet()) {
            diffs.add("Nameservers changed: ${current.nsRecords.joinToString(",")}")
        }
        if (previous.localAction != current.localAction) {
            diffs.add("Local verdict changed: ${previous.localAction} -> ${current.localAction}")
        }
        if (previous.crtShCertCount != current.crtShCertCount && current.crtShCertCount > 0) {
            diffs.add("crt.sh certificates: ${previous.crtShCertCount} -> ${current.crtShCertCount}")
        }
        if (diffs.isEmpty()) diffs.add("No changes since previous scan")
        return diffs
    }

    private data class CoreDnsRaw(
        val dnsA: JSONObject?,
        val dnsAaaa: JSONObject?,
        val dnsNs: JSONObject?,
        val dnsCaa: JSONObject?
    )

    private data class MailDnsRaw(
        val dnsMx: JSONObject?,
        val dnsTxt: JSONObject?,
        val dnsDmarc: JSONObject?,
        val dnsMtaSts: JSONObject?
    )

    private data class ThreatRawBundle(
        val cfRaw: RawDnsThreatProbe,
        val q9Raw: RawDnsThreatProbe,
        val urlhausPair: Pair<ThreatEngineCheck, List<String>>
    )

    private data class WhoisCertsRaw(
        val rdap: JSONObject?,
        val crtInfo: CrtShResult
    )

    private data class ReputationRawBundle(
        val tpRes: TrustpilotRaw,
        val trancoRank: Int?,
        val usRes: UrlscanRaw
    )

    private data class ParsedDnsInfo(
        val aRecords: List<String>,
        val aaaaRecords: List<String>,
        val cnameChain: List<String>,
        val mxRecords: List<String>,
        val nsRecords: List<String>,
        val txtRecords: List<String>,
        val caaRecords: List<String>,
        val domainExists: Boolean,
        val dnssecValid: Boolean,
        val minTtlSec: Int,
        val cnameCloaked: Boolean,
        val hasMail: Boolean,
        val spfPassed: Boolean,
        val spfSummary: String,
        val dmarcPolicy: String,
        val dmarcPassed: Boolean,
        val dnsChecks: List<SecurityCheckItem>,
        val dnsGrade: String
    )

    private data class RdapParsedInfo(
        val created: String,
        val updated: String,
        val expires: String,
        val ageDays: Long?,
        val registrar: String,
        val statuses: List<String>
    )

    private data class RiskAssessment(
        val phishScore: Int,
        val malScore: Int,
        val trustPenalty: Int,
        val overallScore: Int,
        val riskTier: RiskTier,
        val sortedFlags: List<RedFlag>
    )

    private fun buildCanonicalDomain(anatomy: UrlAnatomy): String = buildString {
        if (anatomy.subdomain.isNotEmpty()) { append(anatomy.subdomain); append('.') }
        append(anatomy.rootLabel)
        if (anatomy.tld.isNotEmpty()) { append('.'); append(anatomy.tld) }
    }.lowercase(Locale.ROOT)

    private suspend fun fetchCoreDnsRecords(domain: String, rootDomain: String): CoreDnsRaw = coroutineScope {
        val aDef = async { fetchDnsJson(domain, "A") }
        val aaaaDef = async { fetchDnsJson(domain, "AAAA") }
        val nsDef = async { fetchDnsJson(rootDomain, "NS") }
        val caaDef = async { fetchDnsJson(rootDomain, "CAA") }
        CoreDnsRaw(
            dnsA = aDef.await(),
            dnsAaaa = aaaaDef.await(),
            dnsNs = nsDef.await(),
            dnsCaa = caaDef.await()
        )
    }

    private suspend fun fetchMailDnsRecords(rootDomain: String): MailDnsRaw = coroutineScope {
        val mxDef = async { fetchDnsJson(rootDomain, "MX") }
        val txtDef = async { fetchDnsJson(rootDomain, "TXT") }
        val dmarcDef = async { fetchDnsJson("_dmarc.$rootDomain", "TXT") }
        val mtaStsDef = async { fetchDnsJson("_mta-sts.$rootDomain", "TXT") }
        MailDnsRaw(
            dnsMx = mxDef.await(),
            dnsTxt = txtDef.await(),
            dnsDmarc = dmarcDef.await(),
            dnsMtaSts = mtaStsDef.await()
        )
    }

    private suspend fun fetchThreatRaw(
        app: NullShieldApp,
        domain: String,
        rootDomain: String
    ): ThreatRawBundle = coroutineScope {
        val cfDef = async {
            probeDnsThreatRaw(
                domain = domain,
                engineName = "Cloudflare Security (1.1.1.2)",
                dotIp = "1.1.1.2",
                dotSni = "security.cloudflare-dns.com",
                dohUrl = "https://security.cloudflare-dns.com/dns-query",
                udpIp = "1.1.1.2"
            )
        }
        val q9Def = async {
            probeDnsThreatRaw(
                domain = domain,
                engineName = "Quad9 Threat Intel (9.9.9.9)",
                dotIp = "9.9.9.9",
                dotSni = "dns.quad9.net",
                dohUrl = "https://dns.quad9.net:5053/dns-query",
                udpIp = "9.9.9.9"
            )
        }
        val urlhausDef = async { checkUrlhausWithFallback(app, domain, rootDomain) }
        ThreatRawBundle(
            cfRaw = cfDef.await(),
            q9Raw = q9Def.await(),
            urlhausPair = urlhausDef.await()
        )
    }

    private suspend fun fetchWhoisCerts(rootDomain: String): WhoisCertsRaw = coroutineScope {
        val rdapDef = async { fetchJson("https://rdap.org/domain/$rootDomain", acceptDnsJson = false) }
        val crtDef = async { fetchCrtShInfo(rootDomain) }
        WhoisCertsRaw(rdap = rdapDef.await(), crtInfo = crtDef.await())
    }

    private suspend fun fetchReputationRaw(rootDomain: String): ReputationRawBundle = coroutineScope {
        val tpDef = async { fetchTrustpilotInfo(rootDomain) }
        val trancoDef = async { fetchTrancoRank(rootDomain) }
        val usDef = async { fetchUrlscanInfo(rootDomain) }
        ReputationRawBundle(
            tpRes = tpDef.await(),
            trancoRank = trancoDef.await(),
            usRes = usDef.await()
        )
    }

    private suspend fun fetchIpClusters(
        domain: String,
        aRecords: List<String>,
        aaaaRecords: List<String>
    ): List<IpClusterInfo> = coroutineScope {
        val uniqueIps = (aRecords + aaaaRecords).ifEmpty {
            runCatching { listOfNotNull(InetAddress.getByName(domain).hostAddress) }.getOrDefault(emptyList())
        }.distinct().take(3)
        uniqueIps.map { ip -> async { inspectIp(ip) } }.awaitAll()
    }

    private fun parseDnsAndMail(
        app: NullShieldApp,
        core: CoreDnsRaw,
        mail: MailDnsRaw
    ): ParsedDnsInfo {
        val aRecords = extractAnswers(core.dnsA, setOf(1))
        val aaaaRecords = extractAnswers(core.dnsAaaa, setOf(28))
        val cnameChain = (extractAnswers(core.dnsA, setOf(5)) + extractAnswers(core.dnsAaaa, setOf(5))).distinct()
        val mxRecords = extractAnswers(mail.dnsMx, setOf(15)).take(5)
        val nsRecords = extractAnswers(core.dnsNs, setOf(2)).take(5)
        val txtRecords = extractAnswers(mail.dnsTxt, setOf(16)).take(6)
        val caaRecords = extractAnswers(core.dnsCaa, setOf(257)).take(4)
        val dmarcRecords = extractAnswers(mail.dnsDmarc, setOf(16))
        val mtaStsRecords = extractAnswers(mail.dnsMtaSts, setOf(16))

        val domainExists = aRecords.isNotEmpty() || aaaaRecords.isNotEmpty() || cnameChain.isNotEmpty() || nsRecords.isNotEmpty()
        val dnssecValid = core.dnsA?.optBoolean("AD", false) == true
        val minTtlSec = extractMinTtl(core.dnsA)
        val cnameCloaked = cnameChain.any { app.domainEngine.evaluate(it).action == DnsAction.BLOCKED }

        val hasMail = mxRecords.isNotEmpty()
        val spfRec = txtRecords.firstOrNull { it.contains("v=spf1", ignoreCase = true) }
        val spfHasPlusAll = spfRec?.contains("+all", ignoreCase = true) == true
        val spfPassed = if (!hasMail) !spfHasPlusAll else (spfRec != null && !spfHasPlusAll)
        val spfSummary = when {
            spfHasPlusAll -> "FAIL (+all allows any sender)"
            spfRec == null && !hasMail -> "N/A (No MX)"
            spfRec == null -> "MISSING"
            spfRec.contains("-all", ignoreCase = true) -> "STRICT (-all)"
            spfRec.contains("~all", ignoreCase = true) -> "SOFTFAIL (~all)"
            else -> "PRESENT"
        }

        val dmarcRec = dmarcRecords.firstOrNull { it.contains("v=dmarc1", ignoreCase = true) }
        val dmarcPolicy = when {
            dmarcRec == null && !hasMail -> "N/A (No MX)"
            dmarcRec == null -> "NONE"
            dmarcRec.contains("p=reject", ignoreCase = true) -> "REJECT"
            dmarcRec.contains("p=quarantine", ignoreCase = true) -> "QUARANTINE"
            dmarcRec.contains("p=none", ignoreCase = true) -> "MONITOR (p=none)"
            else -> "PRESENT"
        }
        val dmarcPassed = if (!hasMail) true else (dmarcPolicy == "REJECT" || dmarcPolicy == "QUARANTINE")
        val hasMtaSts = mtaStsRecords.any { it.contains("v=STSv1", ignoreCase = true) }

        val dnsChecks = listOf(
            SecurityCheckItem("DNSSEC", if (dnssecValid) "SIGNED (AD)" else "UNSIGNED", passed = dnssecValid, warnOnly = true),
            SecurityCheckItem("SPF", spfSummary, passed = spfPassed, warnOnly = !spfHasPlusAll),
            SecurityCheckItem("DMARC", dmarcPolicy, passed = dmarcPassed, warnOnly = !dmarcPassed),
            SecurityCheckItem("CAA", if (caaRecords.isNotEmpty()) "${caaRecords.size} CA rule(s)" else "OPTIONAL", passed = caaRecords.isNotEmpty(), warnOnly = true),
            SecurityCheckItem("MX Mail", if (hasMail) "${mxRecords.size} active" else "NONE (Non-mail)", passed = true, warnOnly = false),
            SecurityCheckItem("MTA-STS", if (hasMtaSts) "ACTIVE" else if (!hasMail) "N/A" else "NONE", passed = hasMtaSts || !hasMail, warnOnly = true)
        )
        val dnsPts = if (!hasMail) {
            60 + (if (dnssecValid) 15 else 0) + (if (caaRecords.isNotEmpty()) 15 else 0) + (if (!cnameCloaked) 10 else 0) - (if (spfHasPlusAll) 25 else 0)
        } else {
            (if (dnssecValid) 20 else 0) + (if (spfPassed) 25 else 0) + (if (dmarcPassed) 25 else 0) +
                (if (caaRecords.isNotEmpty()) 15 else 0) + (if (hasMtaSts) 15 else 0)
        }

        return ParsedDnsInfo(
            aRecords = aRecords,
            aaaaRecords = aaaaRecords,
            cnameChain = cnameChain,
            mxRecords = mxRecords,
            nsRecords = nsRecords,
            txtRecords = txtRecords,
            caaRecords = caaRecords,
            domainExists = domainExists,
            dnssecValid = dnssecValid,
            minTtlSec = minTtlSec,
            cnameCloaked = cnameCloaked,
            hasMail = hasMail,
            spfPassed = spfPassed,
            spfSummary = spfSummary,
            dmarcPolicy = dmarcPolicy,
            dmarcPassed = dmarcPassed,
            dnsChecks = dnsChecks,
            dnsGrade = scoreToGrade(dnsPts)
        )
    }

    private fun parseRdap(rdap: JSONObject?): RdapParsedInfo {
        var rdapCreated = ""
        var rdapUpdated = ""
        var rdapExpires = ""
        var domainAgeDays: Long? = null
        var rdapRegistrar = ""
        val rdapStatuses = mutableListOf<String>()

        rdap?.optJSONArray("status")?.let { arr ->
            for (i in 0 until minOf(arr.length(), 6)) rdapStatuses.add(arr.optString(i))
        }
        rdap?.optJSONArray("events")?.let { events ->
            for (i in 0 until events.length()) {
                val ev = events.optJSONObject(i) ?: continue
                val act = ev.optString("eventAction")
                val dt = ev.optString("eventDate").take(10)
                when (act) {
                    "registration" -> {
                        rdapCreated = dt
                        domainAgeDays = runCatching { ChronoUnit.DAYS.between(LocalDate.parse(dt), LocalDate.now()) }.getOrNull()
                    }
                    "last changed" -> rdapUpdated = dt
                    "expiration" -> rdapExpires = dt
                }
            }
        }
        rdap?.optJSONArray("entities")?.let { ents ->
            for (i in 0 until ents.length()) {
                val ent = ents.optJSONObject(i) ?: continue
                val roles = ent.optJSONArray("roles")?.toString().orEmpty()
                if ("registrar" in roles) {
                    val vcard = ent.optJSONArray("vcardArray")?.optJSONArray(1)
                    if (vcard != null) {
                        for (j in 0 until vcard.length()) {
                            val item = vcard.optJSONArray(j)
                            if (item?.optString(0) == "fn") {
                                rdapRegistrar = item.optString(3, "")
                                break
                            }
                        }
                    }
                    if (rdapRegistrar.isBlank()) rdapRegistrar = ent.optString("handle", "")
                    break
                }
            }
        }
        return RdapParsedInfo(rdapCreated, rdapUpdated, rdapExpires, domainAgeDays, rdapRegistrar, rdapStatuses)
    }

    private fun buildThreatMatrix(
        localCheck: ThreatEngineCheck,
        cfCheck: ThreatEngineCheck,
        q9Check: ThreatEngineCheck,
        urlhausCheck: ThreatEngineCheck,
        usRes: UrlscanRaw,
        anatomy: UrlAnatomy,
        lookalike: LookalikeMatch?,
        entropy: Double
    ): List<ThreatEngineCheck> {
        val urlscanCheck = ThreatEngineCheck(
            engineName = "urlscan.io Community",
            status = when (usRes.verdict) {
                "MALICIOUS" -> "THREAT"
                "CLEAN" -> "CLEAN"
                "NO_SCANS" -> "CLEAN"
                else -> "UNREACHABLE"
            },
            isFlagged = usRes.maliciousCount > 0,
            latencyMs = usRes.latencyMs,
            detail = when (usRes.verdict) {
                "MALICIOUS" -> "${usRes.maliciousCount}/${usRes.totalScans} flagged"
                "CLEAN" -> "${usRes.totalScans} public scans"
                "NO_SCANS" -> "0 prior scans"
                else -> "API timeout"
            }
        )
        val heuristicsFlagged = (lookalike != null) || anatomy.isPunycode || anatomy.isIpLiteral ||
            anatomy.suspiciousKeywords.size >= 2 || entropy >= 3.85
        val heuristicsCheck = ThreatEngineCheck(
            engineName = "Local Heuristics",
            status = if (heuristicsFlagged) "SUSPICIOUS" else "CLEAN",
            isFlagged = heuristicsFlagged,
            latencyMs = 1L,
            detail = when {
                lookalike != null -> "Lookalike ${lookalike.similarityPercent}%"
                anatomy.isPunycode -> "IDN / Punycode"
                anatomy.suspiciousKeywords.isNotEmpty() -> "${anatomy.suspiciousKeywords.size} trigger term(s)"
                else -> "Entropy ${String.format(Locale.US, "%.2f", entropy)}"
            }
        )
        return listOf(localCheck, cfCheck, q9Check, urlhausCheck, urlscanCheck, heuristicsCheck)
    }

    private fun computeRiskAssessment(
        domain: String,
        rootDomain: String,
        anatomy: UrlAnatomy,
        lookalike: LookalikeMatch?,
        entropy: Double,
        isCdnHintByName: Boolean,
        localCheck: ThreatEngineCheck,
        cfCheck: ThreatEngineCheck,
        q9Check: ThreatEngineCheck,
        urlhausCheck: ThreatEngineCheck,
        urlhausTags: List<String>,
        parsedDns: ParsedDnsInfo,
        rdapInfo: RdapParsedInfo,
        crtInfo: CrtShResult,
        ipClusters: List<IpClusterInfo>,
        reputation: PublicReputationInfo,
        webProbe: ActiveWebProbeResult?
    ): RiskAssessment {
        val redFlags = mutableListOf<RedFlag>()
        var phishScore = 0
        var malScore = 0
        var trustPenalty = 0

        if (lookalike != null) {
            phishScore += 55
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "LOOKALIKE: Mimics ${lookalike.targetBrand}", "${lookalike.similarityPercent}% similarity (${lookalike.technique}) vs ${lookalike.targetDomain}", tabIndex = 1))
        }
        if (anatomy.isPunycode) {
            phishScore += 45
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "IDN / Punycode Homograph", "ASCII '$domain' renders as '${anatomy.unicodeDomain}'", tabIndex = 1))
        }
        if (anatomy.userInfo.isNotEmpty()) {
            phishScore += 40
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "URL '@' Userinfo Trick", "Deceptive prefix '${anatomy.userInfo}@' hides real destination host", tabIndex = 1))
        }
        if (anatomy.isIpLiteral) {
            phishScore += 30
            malScore += 20
            redFlags.add(RedFlag(RiskSeverity.WARN, "Raw IP Address URL", "Direct IP host bypasses domain reputation & brand identity", tabIndex = 1))
        }
        if (anatomy.isAbusedFreeHost) {
            phishScore += 22
            trustPenalty += 15
            redFlags.add(RedFlag(RiskSeverity.WARN, "Abused Free Hosting: ${anatomy.abusedPlatformName}", "Frequently used in phishing to inherit trusted SSL certificates", tabIndex = 1))
        }
        if (anatomy.isShortener) {
            phishScore += 18
            redFlags.add(RedFlag(RiskSeverity.WARN, "URL Shortener Detected", "Hides final destination — use ACTIVE mode to expand redirect hops", tabIndex = 4))
        }
        if (anatomy.subdomainDepth >= 3) {
            phishScore += 18
            redFlags.add(RedFlag(RiskSeverity.WARN, "Deep Subdomain Nesting (${anatomy.subdomainDepth} levels)", "Common technique to push real domain off mobile screen", tabIndex = 1))
        }
        if (anatomy.suspiciousKeywords.isNotEmpty()) {
            phishScore += minOf(25, anatomy.suspiciousKeywords.size * 10)
            redFlags.add(RedFlag(RiskSeverity.WARN, "Phishing Keywords in URL", "Found: ${anatomy.suspiciousKeywords.take(4).joinToString(", ")}", tabIndex = 1))
        }
        if (anatomy.tld in RISKY_TLDS) {
            phishScore += 18
            trustPenalty += 20
            redFlags.add(RedFlag(RiskSeverity.WARN, "High-Abuse TLD (.${anatomy.tld})", "Extension heavily abused in disposable scam & phishing campaigns", tabIndex = 3))
        }

        if (localCheck.isFlagged) {
            malScore += 45
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Blocked by NullShield Local Engine", localCheck.detail, tabIndex = 0))
        }
        if (cfCheck.isFlagged) {
            malScore += 45
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Flagged by Cloudflare Security (1.1.1.2)", "Active malware or phishing block at Cloudflare Threat Intel", tabIndex = 0))
        }
        if (q9Check.isFlagged) {
            malScore += 45
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Flagged by Quad9 (9.9.9.9)", "Active threat intelligence block at Quad9", tabIndex = 0))
        }
        if (urlhausCheck.isFlagged) {
            malScore += 55
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Reported on URLhaus (abuse.ch)", "Known malware host · tags: ${urlhausTags.joinToString(", ").ifBlank { "malware" }}", tabIndex = 0))
        }
        if (entropy >= 3.75) {
            malScore += 20
            redFlags.add(RedFlag(RiskSeverity.WARN, "High Domain Entropy (${String.format(Locale.US, "%.2f", entropy)})", "Randomly generated label pattern typical of DGA / C2 malware", tabIndex = 1))
        }
        if (parsedDns.cnameCloaked) {
            malScore += 25
            redFlags.add(RedFlag(RiskSeverity.WARN, "CNAME Cloaking Detected", "Disguised tracker hidden behind CNAME chain", tabIndex = 2))
        }
        if (ipClusters.any { it.isPrivate }) {
            malScore += 40
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "DNS Rebinding / Private IP", "External hostname resolves to private LAN or loopback IP", tabIndex = 3))
        }

        val effectiveAgeDays = rdapInfo.ageDays ?: crtInfo.firstCertAgeDays
        if (effectiveAgeDays != null && effectiveAgeDays < 30L) {
            phishScore += 30
            trustPenalty += 35
            val srcNote = if (rdapInfo.ageDays != null) "Registered ${rdapInfo.ageDays}d ago" else "First SSL cert ${effectiveAgeDays}d ago (crt.sh)"
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "FRESH DOMAIN (<30 days)", "$srcNote — #1 indicator of phishing/scam kits", tabIndex = 3))
        } else if (effectiveAgeDays != null && effectiveAgeDays < 180L) {
            trustPenalty += 15
            redFlags.add(RedFlag(RiskSeverity.INFO, "Relatively New Domain (${effectiveAgeDays}d)", "Registered less than 6 months ago", tabIndex = 3))
        }
        if (rdapInfo.statuses.any { it.contains("Hold", ignoreCase = true) }) {
            trustPenalty += 40
            malScore += 25
            redFlags.add(RedFlag(RiskSeverity.CRITICAL, "RDAP Domain Hold / Suspended", "Status: ${rdapInfo.statuses.joinToString(", ")}", tabIndex = 3))
        }
        val isCdnOrAssetHost = isCdnHintByName ||
            ipClusters.any { it.infraType == "CDN" } ||
            ((effectiveAgeDays != null && effectiveAgeDays >= 365L) && ipClusters.any { it.infraType == "CLOUD / HOSTING" })

        val isSuspiciousForFastFlux = !isCdnOrAssetHost && (
            effectiveAgeDays == null || effectiveAgeDays < 180L ||
                lookalike != null || localCheck.isFlagged || cfCheck.isFlagged || q9Check.isFlagged || urlhausCheck.isFlagged
            )
        if (parsedDns.minTtlSec in 1..60 && isSuspiciousForFastFlux) {
            trustPenalty += 15
            redFlags.add(RedFlag(RiskSeverity.WARN, "Fast-Flux Low TTL (${parsedDns.minTtlSec}s)", "Ultra-short DNS TTL on young/untrusted host often used to evade takedowns", tabIndex = 2))
        }
        if (!parsedDns.dnssecValid) trustPenalty += 5
        if (parsedDns.hasMail && !parsedDns.spfPassed) trustPenalty += 15
        if (parsedDns.hasMail && !parsedDns.dmarcPassed) trustPenalty += 15
        if (ipClusters.any { it.isProxyOrVpn }) {
            trustPenalty += 20
            redFlags.add(RedFlag(RiskSeverity.WARN, "Proxy / VPN / Anonymized Host", "Server IP flagged as proxy/VPN/Tor exit", tabIndex = 3))
        }

        val enginesCleanForTitle = !localCheck.isFlagged && !cfCheck.isFlagged &&
            !q9Check.isFlagged && !urlhausCheck.isFlagged && reputation.urlscanMaliciousCount == 0
        val establishedTrusted = enginesCleanForTitle && (
            (reputation.trancoRank != null && reputation.trancoRank <= 10_000) ||
                (effectiveAgeDays != null && effectiveAgeDays >= 1095L)
            )
        if (webProbe != null) {
            if (webProbe.htmlTitleBrandMismatch.isNotBlank() && !establishedTrusted) {
                phishScore += 45
                redFlags.add(RedFlag(RiskSeverity.CRITICAL, "TITLE BRAND MISMATCH", "Page claims '${webProbe.htmlTitleBrandMismatch}' on unrelated domain $rootDomain", tabIndex = 4))
            }
            if (webProbe.htmlExfilTargets.isNotEmpty()) {
                phishScore += 50
                malScore += 35
                redFlags.add(RedFlag(RiskSeverity.CRITICAL, "EXFILTRATION DETECTED", "Form/script targets: ${webProbe.htmlExfilTargets.joinToString(", ")}", tabIndex = 4))
            }
            if (webProbe.htmlHasCardForm && (effectiveAgeDays == null || effectiveAgeDays < 180L || lookalike != null)) {
                phishScore += 40
                redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Sensitive Card / Banking Form", "Detected card/CVV/IBAN/OTP inputs on untrusted or young domain", tabIndex = 4))
            } else if (webProbe.htmlHasPasswordForm && (effectiveAgeDays != null && effectiveAgeDays < 30L)) {
                phishScore += 25
                redFlags.add(RedFlag(RiskSeverity.WARN, "Password Form on Fresh Domain", "Login form hosted on domain <30 days old", tabIndex = 4))
            }
            if (webProbe.redirectChain.any { !it.isHttps }) {
                trustPenalty += 18
                redFlags.add(RedFlag(RiskSeverity.WARN, "Unencrypted HTTP Hop in Redirects", "Traffic downgraded to plaintext HTTP", tabIndex = 4))
            }
            if (webProbe.tlsExpiresDays != null && webProbe.tlsExpiresDays < 0L) {
                trustPenalty += 35
                redFlags.add(RedFlag(RiskSeverity.CRITICAL, "Expired TLS Certificate", "Certificate expired ${-webProbe.tlsExpiresDays} days ago", tabIndex = 4))
            }
        }

        if (reputation.urlscanMaliciousCount > 0) {
            malScore += minOf(35, 14 + reputation.urlscanMaliciousCount * 5)
            phishScore += minOf(25, 10 + reputation.urlscanMaliciousCount * 4)
            redFlags.add(
                RedFlag(
                    if (reputation.urlscanMaliciousCount >= 3) RiskSeverity.CRITICAL else RiskSeverity.WARN,
                    "urlscan.io Malicious Reports (${reputation.urlscanMaliciousCount})",
                    "${reputation.urlscanMaliciousCount} malicious verdict(s) across ${reputation.urlscanTotalScans} public scans",
                    tabIndex = 0
                )
            )
        }
        val tpRating = reputation.trustpilotRating
        if (tpRating != null && reputation.trustpilotReviewCount >= 5) {
            val fmtTp = String.format(Locale.US, "%.1f", tpRating)
            when {
                tpRating < 2.0 -> {
                    trustPenalty += 18
                    phishScore += 10
                    redFlags.add(
                        RedFlag(
                            RiskSeverity.WARN,
                            "Very Low Trustpilot Score ($fmtTp ★)",
                            "Rated $fmtTp/5 across ${reputation.trustpilotReviewCount} public reviews",
                            tabIndex = 0
                        )
                    )
                }
                tpRating < 2.5 -> {
                    trustPenalty += 10
                    redFlags.add(
                        RedFlag(
                            RiskSeverity.WARN,
                            "Low Trustpilot Score ($fmtTp ★)",
                            "Rated $fmtTp/5 across ${reputation.trustpilotReviewCount} public reviews",
                            tabIndex = 0
                        )
                    )
                }
                tpRating >= 4.0 && reputation.trustpilotReviewCount >= 25 -> {
                    trustPenalty = (trustPenalty - 6).coerceAtLeast(0)
                }
            }
        }
        val trRank = reputation.trancoRank
        if (trRank != null) {
            when {
                trRank <= 10_000 -> trustPenalty = (trustPenalty - 10).coerceAtLeast(0)
                trRank <= 100_000 -> trustPenalty = (trustPenalty - 5).coerceAtLeast(0)
            }
        }

        phishScore = phishScore.coerceIn(0, 100)
        malScore = malScore.coerceIn(0, 100)
        trustPenalty = trustPenalty.coerceIn(0, 100)

        val peak = maxOf(phishScore, malScore)
        val overall = maxOf(peak, ((phishScore * 0.45) + (malScore * 0.40) + (trustPenalty * 0.15)).toInt()).coerceIn(0, 100)
        val riskTier = when {
            overall >= 75 -> RiskTier.CRITICAL
            overall >= 55 -> RiskTier.HIGH
            overall >= 30 -> RiskTier.SUSPICIOUS
            overall >= 15 -> RiskTier.LOW
            else -> RiskTier.SAFE
        }

        return RiskAssessment(
            phishScore = phishScore,
            malScore = malScore,
            trustPenalty = trustPenalty,
            overallScore = overall,
            riskTier = riskTier,
            sortedFlags = redFlags.sortedBy { it.severity.ordinal }
        )
    }

    private fun assembleReport(
        app: NullShieldApp,
        scanStartMs: Long,
        activeProbe: Boolean,
        anatomy: UrlAnatomy,
        domain: String,
        rootDomain: String,
        isCdnHintByName: Boolean,
        parsedDns: ParsedDnsInfo,
        threatRaw: ThreatRawBundle,
        whoisRaw: WhoisCertsRaw,
        repRaw: ReputationRawBundle,
        ipClusters: List<IpClusterInfo>,
        webProbe: ActiveWebProbeResult?
    ): SiteForensicsReport {
        val localExplain = app.domainEngine.explain(domain)
        val localSource = if (localExplain.action == DnsAction.BLOCKED) {
            app.domainEngine.findMatchingSourceName(domain, app.configStore.current.sources).orEmpty()
        } else ""

        val entropy = computeEntropy(rootDomain.substringBefore('.'))
        val rawLookalike = detectLookalike(domain, rootDomain)

        val cfCheck = finalizeDnsThreatCheck(threatRaw.cfRaw, parsedDns.domainExists)
        val q9Check = finalizeDnsThreatCheck(threatRaw.q9Raw, parsedDns.domainExists)
        val (rawUrlhausCheck, urlhausTags) = threatRaw.urlhausPair
        val urlhausCheck = if (rawUrlhausCheck.status == "NX_CANDIDATE") {
            if (parsedDns.domainExists) rawUrlhausCheck.copy(status = "THREAT", isFlagged = true)
            else rawUrlhausCheck.copy(status = "CLEAN", isFlagged = false)
        } else rawUrlhausCheck

        val reputation = PublicReputationInfo(
            trustpilotRating = repRaw.tpRes.rating,
            trustpilotReviewCount = repRaw.tpRes.reviewCount,
            trustpilotStatus = repRaw.tpRes.status,
            trancoRank = repRaw.trancoRank,
            urlscanVerdict = repRaw.usRes.verdict,
            urlscanTotalScans = repRaw.usRes.totalScans,
            urlscanMaliciousCount = repRaw.usRes.maliciousCount,
            urlscanLatencyMs = repRaw.usRes.latencyMs
        )

        val localCheck = ThreatEngineCheck(
            engineName = "NullShield Engine",
            status = localExplain.action.name,
            isFlagged = localExplain.action == DnsAction.BLOCKED,
            latencyMs = (localExplain.elapsedMicros / 1000L),
            detail = localSource.ifBlank { localExplain.reason.name }
        )

        val rdapInfo = parseRdap(whoisRaw.rdap)
        val effectiveAgeDays = rdapInfo.ageDays ?: whoisRaw.crtInfo.firstCertAgeDays
        val allThreatEnginesClean = !localCheck.isFlagged && !cfCheck.isFlagged &&
            !q9Check.isFlagged && !urlhausCheck.isFlagged && reputation.urlscanMaliciousCount == 0
        val noDomainHold = rdapInfo.statuses.none { it.contains("Hold", ignoreCase = true) }
        val isTrustedHighRepDomain = allThreatEnginesClean && noDomainHold &&
            !anatomy.isPunycode && anatomy.userInfo.isEmpty() && (
                (reputation.trancoRank != null && reputation.trancoRank <= 10_000) ||
                    (effectiveAgeDays != null && effectiveAgeDays >= 1095L)
            )
        // Suppress heuristic lookalike false positives on high-reputation global / established clean domains (2A).
        val lookalike = if (isTrustedHighRepDomain) null else rawLookalike

        val threatMatrix = buildThreatMatrix(
            localCheck = localCheck,
            cfCheck = cfCheck,
            q9Check = q9Check,
            urlhausCheck = urlhausCheck,
            usRes = repRaw.usRes,
            anatomy = anatomy,
            lookalike = lookalike,
            entropy = entropy
        )
        val risk = computeRiskAssessment(
            domain = domain,
            rootDomain = rootDomain,
            anatomy = anatomy,
            lookalike = lookalike,
            entropy = entropy,
            isCdnHintByName = isCdnHintByName,
            localCheck = localCheck,
            cfCheck = cfCheck,
            q9Check = q9Check,
            urlhausCheck = urlhausCheck,
            urlhausTags = urlhausTags,
            parsedDns = parsedDns,
            rdapInfo = rdapInfo,
            crtInfo = whoisRaw.crtInfo,
            ipClusters = ipClusters,
            reputation = reputation,
            webProbe = webProbe
        )

        return SiteForensicsReport(
            scannedAtMs = System.currentTimeMillis(),
            domain = domain,
            rootDomain = rootDomain,
            activeProbeUsed = activeProbe,
            overallScore = risk.overallScore,
            riskTier = risk.riskTier,
            phishingScore = risk.phishScore,
            malwareScore = risk.malScore,
            trustInfraScore = risk.trustPenalty,
            redFlags = risk.sortedFlags,
            anatomy = anatomy,
            lookalike = lookalike,
            entropy = entropy,
            localAction = localExplain.action.name,
            localRuleDetail = localExplain.matchedDetail,
            localSourceName = localSource,
            localLatencyMicros = localExplain.elapsedMicros,
            threatMatrix = threatMatrix,
            urlhausTags = urlhausTags,
            dnsGrade = parsedDns.dnsGrade,
            dnsChecks = parsedDns.dnsChecks,
            aRecords = parsedDns.aRecords,
            aaaaRecords = parsedDns.aaaaRecords,
            cnameChain = parsedDns.cnameChain,
            cnameCloaked = parsedDns.cnameCloaked,
            mxRecords = parsedDns.mxRecords,
            nsRecords = parsedDns.nsRecords,
            caaRecords = parsedDns.caaRecords,
            txtRecords = parsedDns.txtRecords,
            minTtlSec = parsedDns.minTtlSec,
            dnssecValid = parsedDns.dnssecValid,
            spfSummary = parsedDns.spfSummary,
            dmarcSummary = parsedDns.dmarcPolicy,
            rdapCreated = rdapInfo.created,
            rdapUpdated = rdapInfo.updated,
            rdapExpires = rdapInfo.expires,
            domainAgeDays = rdapInfo.ageDays,
            rdapRegistrar = rdapInfo.registrar,
            rdapStatuses = rdapInfo.statuses,
            crtShFirstCertDate = whoisRaw.crtInfo.firstCertDate,
            crtShCertCount = whoisRaw.crtInfo.certCount,
            crtShSubdomains = whoisRaw.crtInfo.subdomains,
            ipClusters = ipClusters,
            webGrade = webProbe?.webGrade ?: "STEALTH",
            webHeaderChecks = webProbe?.headerChecks ?: emptyList(),
            redirectChain = webProbe?.redirectChain ?: emptyList(),
            tlsProtocol = webProbe?.tlsProtocol ?: "",
            tlsCipher = webProbe?.tlsCipher ?: "",
            tlsSubjectCn = webProbe?.tlsSubjectCn ?: "",
            tlsIssuer = webProbe?.tlsIssuer ?: "",
            tlsExpiresDays = webProbe?.tlsExpiresDays,
            tlsSanCount = webProbe?.tlsSanCount ?: 0,
            tlsSanSample = webProbe?.tlsSanSample ?: emptyList(),
            serverBanner = webProbe?.serverBanner ?: "",
            hasRobotsTxt = webProbe?.hasRobotsTxt,
            hasSecurityTxt = webProbe?.hasSecurityTxt,
            htmlTitle = webProbe?.htmlTitle ?: "",
            htmlTitleBrandMismatch = if (isTrustedHighRepDomain) "" else (webProbe?.htmlTitleBrandMismatch ?: ""),
            htmlHasPasswordForm = webProbe?.htmlHasPasswordForm ?: false,
            htmlHasCardForm = webProbe?.htmlHasCardForm ?: false,
            htmlExfilTargets = webProbe?.htmlExfilTargets ?: emptyList(),
            scanDurationMs = (System.currentTimeMillis() - scanStartMs).coerceAtLeast(1L),
            reputation = reputation
        )
    }

    suspend fun analyze(
        app: NullShieldApp,
        rawInput: String,
        activeProbe: Boolean,
        previousReport: SiteForensicsReport? = null
    ): SiteForensicsReport? = coroutineScope {
        val scanStartMs = System.currentTimeMillis()
        val anatomy = parseUrlAnatomy(rawInput) ?: return@coroutineScope null
        val domain = buildCanonicalDomain(anatomy)
        val rootDomain = DomainEngine.extractRootDomain(domain).ifBlank { domain }
        val isCdnHintByName = CDN_HOST_HINTS.any { h -> domain.contains(h) || rootDomain.contains(h) }

        val coreDnsDef = async { fetchCoreDnsRecords(domain, rootDomain) }
        val mailDnsDef = async { fetchMailDnsRecords(rootDomain) }
        val threatDef = async { fetchThreatRaw(app, domain, rootDomain) }
        val whoisDef = async { fetchWhoisCerts(rootDomain) }
        val repDef = async { fetchReputationRaw(rootDomain) }
        val activeWebDef = if (activeProbe) {
            async { runActiveWebProbe(app, rawInput, domain, rootDomain, isCdnHintByName) }
        } else null

        val coreDns = coreDnsDef.await()
        val mailDns = mailDnsDef.await()
        val parsedDns = parseDnsAndMail(app, coreDns, mailDns)
        val ipClustersDef = async { fetchIpClusters(domain, parsedDns.aRecords, parsedDns.aaaaRecords) }

        val threatRaw = threatDef.await()
        val whoisRaw = whoisDef.await()
        val repRaw = repDef.await()
        val ipClusters = ipClustersDef.await()
        val webProbe = activeWebDef?.await()

        val draft = assembleReport(
            app = app,
            scanStartMs = scanStartMs,
            activeProbe = activeProbe,
            anatomy = anatomy,
            domain = domain,
            rootDomain = rootDomain,
            isCdnHintByName = isCdnHintByName,
            parsedDns = parsedDns,
            threatRaw = threatRaw,
            whoisRaw = whoisRaw,
            repRaw = repRaw,
            ipClusters = ipClusters,
            webProbe = webProbe
        )
        val diffs = if (previousReport != null) computeDiff(previousReport, draft) else emptyList()
        draft.copy(diffNotes = diffs)
    }

    private fun parseUrlAnatomy(rawInput: String): UrlAnatomy? {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return null
        val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        val parsedUrl = runCatching { URL(withScheme) }.getOrNull()
        val scheme = parsedUrl?.protocol?.lowercase(Locale.ROOT) ?: "https"
        val userInfo = parsedUrl?.userInfo.orEmpty()
        val rawHost = (parsedUrl?.host ?: trimmed.substringBefore("/").substringBefore("?"))
            .trim().trimEnd('.').lowercase(Locale.ROOT)
        if (rawHost.isEmpty()) return null

        val port = parsedUrl?.port ?: -1
        val pathAndQuery = buildString {
            val p = parsedUrl?.path.orEmpty()
            val q = parsedUrl?.query.orEmpty()
            if (p.isNotEmpty() && p != "/") append(p)
            if (q.isNotEmpty()) { append('?'); append(q) }
        }

        val isIp = IPV4_LITERAL_REGEX.matches(rawHost) || rawHost.contains(':')
        val normHost = if (isIp) rawHost else (ConfigStore.normalizeDomain(rawHost) ?: rawHost)
        val root = if (isIp) rawHost else DomainEngine.extractRootDomain(normHost).ifBlank { normHost }
        val tld = if (isIp) "" else root.substringAfterLast('.', "")
        val rootLabel = if (isIp) rawHost else root.substringBeforeLast('.', root)
        val sub = if (!isIp && normHost.length > root.length && normHost.endsWith(".$root")) {
            normHost.removeSuffix(".$root")
        } else ""
        val subDepth = if (sub.isEmpty()) 0 else sub.count { it == '.' } + 1

        val isPunycode = normHost.startsWith("xn--") || normHost.contains(".xn--")
        val unicodeDom = runCatching { IDN.toUnicode(normHost) }.getOrDefault(normHost)
        val isShortener = root in SHORTENERS || normHost in SHORTENERS
        val abusedEntry = ABUSED_PLATFORMS.entries.firstOrNull { normHost == it.key || normHost.endsWith(".${it.key}") }

        val fullLower = "$normHost/$pathAndQuery".lowercase(Locale.ROOT)
        val foundKw = SUSPICIOUS_PATH_KEYWORDS.filter { kw -> fullLower.contains(kw) }.distinct()
        val hasObf = pathAndQuery.length > 90 || BASE64_OBF_REGEX.containsMatchIn(pathAndQuery)

        return UrlAnatomy(
            rawInput = trimmed,
            scheme = scheme,
            userInfo = userInfo,
            subdomain = sub,
            rootLabel = rootLabel,
            tld = tld,
            port = port,
            pathAndQuery = pathAndQuery,
            subdomainDepth = subDepth,
            isIpLiteral = isIp,
            isShortener = isShortener,
            isAbusedFreeHost = abusedEntry != null,
            abusedPlatformName = abusedEntry?.value ?: "",
            isPunycode = isPunycode,
            unicodeDomain = unicodeDom,
            suspiciousKeywords = foundKw,
            hasObfuscatedParams = hasObf
        )
    }

    private fun normalizeConfusables(s: String): String {
        return s.lowercase(Locale.ROOT)
            .replace("rn", "m")
            .replace("vv", "w")
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('5', 's')
            .replace('4', 'a')
            .replace('7', 't')
            .replace('а', 'a') // Cyrillic
            .replace('е', 'e')
            .replace('о', 'o')
            .replace('р', 'p')
            .replace('с', 'c')
            .replace('х', 'x')
            .replace('і', 'i')
    }

    private fun isKnownOfficialBrandDomain(domain: String, rootDomain: String): Boolean {
        return PROTECTED_BRANDS.any { it.matchesOfficialDomain(domain, rootDomain) }
    }

    private fun detectLookalike(domain: String, rootDomain: String): LookalikeMatch? {
        // First pass: if domain belongs to ANY official domain of ANY protected brand, never flag as lookalike.
        if (isKnownOfficialBrandDomain(domain, rootDomain)) return null

        val normFull = normalizeConfusables(domain)
        val sld = normalizeConfusables(rootDomain.substringBefore('.'))
        val subPart = if (domain.length > rootDomain.length) normalizeConfusables(domain.removeSuffix(".$rootDomain")) else ""

        for (brand in PROTECTED_BRANDS) {
            val primary = brand.primaryDomain
            val primarySld = primary.substringBefore('.')

            // 1. Subdomain spoofing: e.g. pbz.hr.verify-session.xyz or paypal.com.evil.top
            val subHasOfficial = brand.officialDomains.any { off -> off.length >= 6 && subPart.contains(off) }
            val subHasToken = brand.tokens.any { it.length >= 4 && subPart.contains(it) }
            if (subPart.isNotEmpty() && (subHasOfficial || subHasToken)) {
                return LookalikeMatch(brand.displayName, primary, 96, "Subdomain Spoofing", domain)
            }

            // 2. Combosquatting: e.g. posta-paket-hr.xyz or revolut-verify.top
            val comboToken = brand.tokens.firstOrNull { tok -> tok.length >= 4 && sld.contains(tok) && sld != tok }
            if (comboToken != null) {
                return LookalikeMatch(brand.displayName, primary, 92, "Combosquatting ($comboToken)", domain)
            }

            // 3. TLD Swap against primary / official SLDs (>= 5 chars to avoid short ccTLD collisions)
            val matchedSld = brand.officialDomains
                .map { it.substringBefore('.') }
                .firstOrNull { it.length >= 5 && sld == it }
            if (matchedSld != null) {
                return LookalikeMatch(brand.displayName, primary, 95, "TLD Swap", domain)
            }

            // 4. Typosquatting (Damerau-Levenshtein <= 2 for brands >= 6 chars, or <= 1 for 4-5 chars)
            if (primarySld.length >= 4 && kotlin.math.abs(sld.length - primarySld.length) <= 2) {
                val dist = damerauLevenshtein(sld, primarySld)
                val maxDist = if (primarySld.length >= 6) 2 else 1
                if (dist in 1..maxDist) {
                    val sim = ((1.0 - dist.toDouble() / maxOf(sld.length, primarySld.length)) * 100.0).toInt().coerceIn(70, 98)
                    val tech = if (normFull != domain.lowercase(Locale.ROOT)) "Homoglyph / Typosquatting" else "Typosquatting (edit=$dist)"
                    return LookalikeMatch(brand.displayName, primary, sim, tech, domain)
                }
            }
        }
        return null
    }

    private fun damerauLevenshtein(a: String, b: String): Int {
        val m = a.length
        val n = b.length
        val d = Array(m + 1) { IntArray(n + 1) }
        for (i in 0..m) d[i][0] = i
        for (j in 0..n) d[0][j] = j
        for (i in 1..m) {
            for (j in 1..n) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                var best = min(min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost)
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) {
                    best = min(best, d[i - 2][j - 2] + 1)
                }
                d[i][j] = best
            }
        }
        return d[m][n]
    }

    private data class RawDnsThreatProbe(
        val engineName: String,
        val reached: Boolean,
        val rcode: Int,
        val isZeroIp: Boolean,
        val latencyMs: Long,
        val transport: String
    )

    private fun probeDnsThreatRaw(
        domain: String,
        engineName: String,
        dotIp: String,
        dotSni: String,
        dohUrl: String,
        udpIp: String
    ): RawDnsThreatProbe {
        val resolver = DnsUpstreamResolver()
        val t0 = System.nanoTime()
        return try {
            val q = DnsCodec.buildSimpleQuery(domain, 1, txId = 0x6C12)
            var transport = "DoT"
            // 1. Direct IP DoT (encrypted, immune to Anti-DoH hostname blocking)
            var resp = resolver.resolve(q, UpstreamPreset("dot", engineName, engineName, DnsProtocol.DOT, dotIp, tlsHost = dotSni, port = 853))
            // 2. Fallback to DoH
            if (resp == null || resp.size < 12) {
                transport = "DoH"
                resp = resolver.resolve(q, UpstreamPreset("doh", engineName, engineName, DnsProtocol.DOH, dohUrl))
            }
            // 3. Fallback to direct IP UDP
            if (resp == null || resp.size < 12) {
                transport = "UDP"
                resp = resolver.resolve(q, UpstreamPreset("udp", engineName, engineName, DnsProtocol.UDP, udpIp, port = 53))
            }
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            if (resp == null || resp.size < 12) {
                RawDnsThreatProbe(engineName, reached = false, rcode = -1, isZeroIp = false, latencyMs = ms, transport = "")
            } else {
                val rcode = resp[3].toInt() and 0x0F
                val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
                val isZeroIp = anCount > 0 && resp.size >= 4 &&
                    resp[resp.size - 4].toInt() == 0 && resp[resp.size - 3].toInt() == 0 &&
                    resp[resp.size - 2].toInt() == 0 && resp[resp.size - 1].toInt() == 0
                RawDnsThreatProbe(engineName, reached = true, rcode = rcode, isZeroIp = isZeroIp, latencyMs = ms, transport = transport)
            }
        } catch (_: Exception) {
            RawDnsThreatProbe(engineName, reached = false, rcode = -1, isZeroIp = false, latencyMs = ((System.nanoTime() - t0) / 1_000_000L), transport = "")
        } finally {
            resolver.close()
        }
    }

    private fun finalizeDnsThreatCheck(probe: RawDnsThreatProbe, domainExists: Boolean): ThreatEngineCheck {
        if (!probe.reached) {
            return ThreatEngineCheck(probe.engineName, "UNREACHABLE", false, probe.latencyMs)
        }
        val blocked = probe.isZeroIp || (probe.rcode == 3 && domainExists)
        return ThreatEngineCheck(
            engineName = probe.engineName,
            status = if (blocked) "THREAT" else "CLEAN",
            isFlagged = blocked,
            latencyMs = probe.latencyMs,
            detail = probe.transport
        )
    }

    private fun checkUrlhausWithFallback(
        app: NullShieldApp,
        domain: String,
        rootDomain: String
    ): Pair<ThreatEngineCheck, List<String>> {
        val t0 = System.nanoTime()
        // 1. Instant local URLhaus / Malware feed cache check if downloaded on device
        val localHit = checkLocalMalwareFeedFiles(app, domain, rootDomain)
        if (localHit != null) {
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            return ThreatEngineCheck("URLhaus (Local Feed)", "REPORTED", true, ms, localHit) to listOf("malware", localHit)
        }

        // 2. Try URLhaus API briefly (succeeds only if unauthenticated access is permitted)
        try {
            val body = "host=" + URLEncoder.encode(domain, "UTF-8")
            val conn = (URL("https://urlhaus-api.abuse.ch/v1/host/").openConnection() as HttpURLConnection).apply {
                connectTimeout = 1500
                readTimeout = 1500
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                setRequestProperty("User-Agent", "NullShield/3.7")
            }
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            if (code in 200..299) {
                val json = JSONObject(conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() })
                val qStatus = json.optString("query_status")
                if (qStatus == "ok") {
                    val tags = LinkedHashSet<String>()
                    val urls = json.optJSONArray("urls")
                    if (urls != null) {
                        for (i in 0 until minOf(urls.length(), 10)) {
                            val u = urls.optJSONObject(i) ?: continue
                            u.optString("threat").takeIf { it.isNotBlank() }?.let { tags.add(it) }
                            u.optJSONArray("tags")?.let { ta ->
                                for (k in 0 until ta.length()) ta.optString(k).takeIf { it.isNotBlank() }?.let { tags.add(it) }
                            }
                        }
                    }
                    val count = json.optInt("url_count", urls?.length() ?: 1)
                    return ThreatEngineCheck("URLhaus (abuse.ch)", "REPORTED", true, ms, "$count malicious URL(s)") to tags.take(6)
                } else if (qStatus == "no_results") {
                    return ThreatEngineCheck("URLhaus (abuse.ch)", "CLEAN", false, ms, "API") to emptyList()
                }
            }
            conn.disconnect()
        } catch (_: Exception) {
        }

        // 3. Resilient live fallback: CleanBrowsing Security Filter (aggregates URLhaus, PhishTank & OpenPhish — 0 API key)
        val cbProbe = probeDnsThreatRaw(
            domain = domain,
            engineName = "CleanBrowsing · URLhaus",
            dotIp = "185.228.168.9",
            dotSni = "security-filter-dns.cleanbrowsing.org",
            dohUrl = "https://doh.cleanbrowsing.org/doh/security-filter/",
            udpIp = "185.228.168.9"
        )
        if (!cbProbe.reached) {
            return ThreatEngineCheck("CleanBrowsing · URLhaus", "UNREACHABLE", false, cbProbe.latencyMs) to emptyList()
        }
        if (cbProbe.isZeroIp) {
            return ThreatEngineCheck("CleanBrowsing · URLhaus", "THREAT", true, cbProbe.latencyMs, cbProbe.transport) to listOf("malware/phishing")
        }
        if (cbProbe.rcode == 3) {
            return ThreatEngineCheck("CleanBrowsing · URLhaus", "NX_CANDIDATE", false, cbProbe.latencyMs, cbProbe.transport) to emptyList()
        }
        return ThreatEngineCheck("CleanBrowsing · URLhaus", "CLEAN", false, cbProbe.latencyMs, cbProbe.transport) to emptyList()
    }

    private fun checkLocalMalwareFeedFiles(app: NullShieldApp, domain: String, rootDomain: String): String? {
        val listsDir = java.io.File(app.filesDir, "lists")
        if (!listsDir.exists()) return null
        val feedIds = listOf("urlhaus_malware" to "URLhaus", "phishing_army" to "Phishing Army", "hagezi_tif_full" to "HaGeZi TIF")
        for ((id, label) in feedIds) {
            val f = java.io.File(listsDir, "$id.list")
            if (!f.exists() || f.length() <= 0L) continue
            val matched = runCatching {
                f.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.any { line ->
                        val l = line.trim().lowercase(Locale.ROOT)
                        l == domain || l == rootDomain || l == "||$domain^" || l == "||$rootDomain^" || l.endsWith(" $domain") || l.endsWith(" $rootDomain")
                    }
                }
            }.getOrDefault(false)
            if (matched) return label
        }
        return null
    }

    private data class CrtShResult(val firstCertDate: String, val firstCertAgeDays: Long?, val certCount: Int, val subdomains: List<String>)

    private fun fetchCrtShInfo(rootDomain: String): CrtShResult {
        var conn: HttpURLConnection? = null
        return try {
            val q = URLEncoder.encode("%.$rootDomain", "UTF-8")
            conn = (URL("https://crt.sh/?q=$q&output=json").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4000
                readTimeout = 4500
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NullShield/3.8")
            }
            if (conn.responseCode !in 200..299) return CrtShResult("", null, 0, emptyList())
            val raw = readBoundedText(conn, 200_000)
            val arr = JSONArray(raw)
            var earliest = ""
            val subs = LinkedHashSet<String>()
            for (i in 0 until minOf(arr.length(), 200)) {
                val obj = arr.optJSONObject(i) ?: continue
                val nb = obj.optString("not_before", "").take(10)
                if (nb.length == 10 && (earliest.isEmpty() || nb < earliest)) earliest = nb
                val nameVal = obj.optString("name_value", "")
                nameVal.lines().forEach { line ->
                    val cleaned = line.trim().removePrefix("*.").lowercase(Locale.ROOT)
                    if (cleaned.endsWith(rootDomain) && cleaned != rootDomain && subs.size < 12) {
                        subs.add(cleaned)
                    }
                }
            }
            val age = if (earliest.length == 10) {
                runCatching { ChronoUnit.DAYS.between(LocalDate.parse(earliest), LocalDate.now()) }.getOrNull()
            } else null
            CrtShResult(earliest, age, arr.length(), subs.toList())
        } catch (_: Exception) {
            CrtShResult("", null, 0, emptyList())
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun inspectIp(ip: String): IpClusterInfo {
        val isPrivate = ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("192.168.") ||
            ip.startsWith("169.254.") || ip == "::1" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80")
        val ptr = runCatching {
            val h = InetAddress.getByName(ip).canonicalHostName
            if (h == ip) "" else h
        }.getOrDefault("")
        val info = if (!isPrivate) fetchJson("https://ipwho.is/$ip", acceptDnsJson = false) else null
        val conn = info?.optJSONObject("connection")
        val asn = conn?.optInt("asn", 0) ?: 0
        val org = conn?.optString("org").orEmpty().ifBlank { conn?.optString("isp").orEmpty() }
        val country = info?.optString("country", "").orEmpty()
        val city = info?.optString("city", "").orEmpty()
        val sec = info?.optJSONObject("security")
        val proxyVpn = (sec?.optBoolean("proxy", false) == true) ||
            (sec?.optBoolean("vpn", false) == true) ||
            (sec?.optBoolean("tor", false) == true)
        val orgLower = org.lowercase(Locale.ROOT)
        val infraType = when {
            isPrivate -> "PRIVATE / LAN"
            proxyVpn -> "PROXY / VPN"
            listOf("cloudflare", "akamai", "fastly", "cloudfront", "incapsula").any { it in orgLower } -> "CDN"
            listOf("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "hetzner", "ovh", "linode", "vultr", "contabo").any { it in orgLower } -> "CLOUD / HOSTING"
            else -> "HOSTING / ISP"
        }
        return IpClusterInfo(ip, ptr, country, city, asn, org, proxyVpn, isPrivate, infraType)
    }

    private data class ActiveWebProbeResult(
        val webGrade: String,
        val headerChecks: List<SecurityCheckItem>,
        val redirectChain: List<RedirectNode>,
        val tlsProtocol: String,
        val tlsCipher: String,
        val tlsSubjectCn: String,
        val tlsIssuer: String,
        val tlsExpiresDays: Long?,
        val tlsSanCount: Int,
        val tlsSanSample: List<String>,
        val serverBanner: String,
        val hasRobotsTxt: Boolean?,
        val hasSecurityTxt: Boolean?,
        val htmlTitle: String,
        val htmlTitleBrandMismatch: String,
        val htmlHasPasswordForm: Boolean,
        val htmlHasCardForm: Boolean,
        val htmlExfilTargets: List<String>
    )

    private fun runActiveWebProbe(app: NullShieldApp, rawInput: String, domain: String, rootDomain: String, isCdnHint: Boolean): ActiveWebProbeResult {
        val redirects = mutableListOf<RedirectNode>()
        var currentUrl = if (rawInput.startsWith("http://", true) || rawInput.startsWith("https://", true)) rawInput else "https://$domain"
        var finalConn: HttpURLConnection? = null
        var tlsProto = ""
        var tlsCipher = ""
        var tlsCn = ""
        var tlsIssuer = ""
        var tlsExpDays: Long? = null
        var sanCount = 0
        val sanSample = mutableListOf<String>()

        try {
            for (step in 1..6) {
                val urlObj = URL(currentUrl)
                val host = urlObj.host.lowercase(Locale.ROOT)
                val isHttps = urlObj.protocol.equals("https", true)
                val isBlk = app.domainEngine.evaluate(host).action == DnsAction.BLOCKED
                val conn = (urlObj.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 3500
                    readTimeout = 4000
                    instanceFollowRedirects = false
                    requestMethod = "GET"
                    setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14) NullShield-Forensics/3.7")
                    setRequestProperty("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
                }
                conn.connect()
                val code = conn.responseCode
                redirects.add(RedirectNode(step, code, host, currentUrl, isHttps, isBlk))

                if (conn is HttpsURLConnection && tlsIssuer.isEmpty()) {
                    tlsCipher = runCatching { conn.cipherSuite.orEmpty() }.getOrDefault("")
                    tlsProto = if (tlsCipher.contains("TLS_AES") || tlsCipher.contains("CHACHA20")) "TLS 1.3" else "TLS 1.2"
                    val cert = runCatching { conn.serverCertificates.firstOrNull() as? X509Certificate }.getOrNull()
                    if (cert != null) {
                        tlsIssuer = cert.issuerX500Principal?.name?.substringAfter("O=")?.substringBefore(",") ?: "Unknown CA"
                        tlsCn = cert.subjectX500Principal?.name?.substringAfter("CN=")?.substringBefore(",") ?: host
                        tlsExpDays = (cert.notAfter.time - System.currentTimeMillis()) / 86_400_000L
                        runCatching {
                            val sans = cert.subjectAlternativeNames
                            if (sans != null) {
                                sanCount = sans.size
                                for (entry in sans) {
                                    val name = entry.getOrNull(1)?.toString() ?: continue
                                    if (sanSample.size < 8) sanSample.add(name)
                                }
                            }
                        }
                    }
                }

                val loc = conn.getHeaderField("Location")
                if (code in 300..399 && !loc.isNullOrBlank()) {
                    val nextUrl = if (loc.startsWith("http", true)) loc else URL(urlObj, loc).toString()
                    conn.disconnect()
                    currentUrl = nextUrl
                } else {
                    finalConn = conn
                    break
                }
            }
        } catch (_: Exception) {
        }

        val active = finalConn
        val hsts = active?.getHeaderField("Strict-Transport-Security")
        val csp = active?.getHeaderField("Content-Security-Policy")
        val xfo = active?.getHeaderField("X-Frame-Options")
        val xcto = active?.getHeaderField("X-Content-Type-Options")
        val refPol = active?.getHeaderField("Referrer-Policy")
        val permPol = active?.getHeaderField("Permissions-Policy")
        val coop = active?.getHeaderField("Cross-Origin-Opener-Policy")
        val serverBanner = listOfNotNull(
            active?.getHeaderField("Server"),
            active?.getHeaderField("X-Powered-By"),
            if (active?.getHeaderField("CF-Ray") != null) "Cloudflare" else null
        ).joinToString(" · ")

        val headerChecks = listOf(
            SecurityCheckItem("HSTS", if (hsts != null) (if ("preload" in hsts) "PRELOAD" else "ACTIVE") else "MISSING", passed = hsts != null),
            SecurityCheckItem("CSP", if (csp != null) "ACTIVE" else "MISSING", passed = csp != null),
            SecurityCheckItem("X-Frame-Opt", xfo?.take(12) ?: "MISSING", passed = xfo != null),
            SecurityCheckItem("X-Content-Type", xcto?.take(12) ?: "MISSING", passed = xcto != null),
            SecurityCheckItem("Referrer-Pol", refPol?.take(14) ?: "MISSING", passed = refPol != null, warnOnly = true),
            SecurityCheckItem("Permissions", if (permPol != null) "ACTIVE" else "MISSING", passed = permPol != null, warnOnly = true),
            SecurityCheckItem("COOP", coop?.take(12) ?: "NONE", passed = coop != null, warnOnly = true)
        )

        var hdrScore = 0
        val certValid = tlsIssuer.isNotEmpty() && (tlsExpDays == null || tlsExpDays >= 0L)
        if (certValid) {
            hdrScore += if (tlsProto == "TLS 1.3") 50 else 40
            if (isCdnHint) hdrScore += 20 // Static/CDN endpoints rarely send full HTML browser security headers
        }
        if (hsts != null) hdrScore += 18
        if (csp != null) hdrScore += 14
        if (xfo != null) hdrScore += 6
        if (xcto != null) hdrScore += 6
        if (refPol != null) hdrScore += 6
        val webGrade = if (active == null && !certValid) "ERR" else scoreToGrade(hdrScore.coerceIn(0, 100))

        // Safe passive HTML text scan (max 64 KB, zero JS execution)
        var htmlTitle = ""
        var titleMismatch = ""
        var hasPwd = false
        var hasCard = false
        val exfils = LinkedHashSet<String>()

        if (active != null) {
            val contentType = active.contentType.orEmpty().lowercase(Locale.ROOT)
            if (contentType.contains("html") || contentType.contains("text") || contentType.isEmpty()) {
                val html = runCatching { readBoundedText(active, 65_536) }.getOrDefault("")
                if (html.isNotEmpty()) {
                    HTML_TITLE_REGEX
                        .find(html)?.groupValues?.getOrNull(1)?.let {
                            htmlTitle = it.replace(WHITESPACE_REGEX, " ").trim().take(100)
                        }
                    val htmlLower = html.lowercase(Locale.ROOT)
                    hasPwd = HTML_PWD_REGEX.containsMatchIn(htmlLower)
                    hasCard = HTML_CARD_REGEX.containsMatchIn(htmlLower) &&
                        htmlLower.contains("<input")

                    if (htmlLower.contains("api.telegram.org/bot")) exfils.add("Telegram Bot API")
                    if (htmlLower.contains("discord.com/api/webhooks")) exfils.add("Discord Webhook")

                    // Check cross-domain <form action="https://otherdomain/...">
                    HTML_FORM_ACTION_REGEX
                        .findAll(html).take(4).forEach { m ->
                            val targetHost = runCatching { URL(m.groupValues[1]).host.lowercase(Locale.ROOT) }.getOrDefault("")
                            if (targetHost.isNotEmpty() && !targetHost.endsWith(rootDomain)) {
                                exfils.add("Cross-domain form -> $targetHost")
                            }
                        }

                    // Check Title vs Brand Mismatch
                    if (htmlTitle.isNotBlank() && !isKnownOfficialBrandDomain(domain, rootDomain)) {
                        val titleLow = htmlTitle.lowercase(Locale.ROOT)
                        for (brand in PROTECTED_BRANDS) {
                            val matchedName = titleLow.contains(brand.displayName.lowercase(Locale.ROOT)) ||
                                brand.tokens.any { it.length >= 4 && titleLow.contains(it) }
                            if (matchedName) {
                                titleMismatch = "${brand.displayName} (official: ${brand.primaryDomain})"
                                break
                            }
                        }
                    }
                }
            }
            runCatching { active.disconnect() }
        }

        val hasRobots = quickHeadExists("https://$domain/robots.txt")
        val hasSecTxt = quickHeadExists("https://$domain/.well-known/security.txt")

        return ActiveWebProbeResult(
            webGrade = webGrade,
            headerChecks = headerChecks,
            redirectChain = redirects,
            tlsProtocol = tlsProto,
            tlsCipher = tlsCipher,
            tlsSubjectCn = tlsCn,
            tlsIssuer = tlsIssuer,
            tlsExpiresDays = tlsExpDays,
            tlsSanCount = sanCount,
            tlsSanSample = sanSample,
            serverBanner = serverBanner,
            hasRobotsTxt = hasRobots,
            hasSecurityTxt = hasSecTxt,
            htmlTitle = htmlTitle,
            htmlTitleBrandMismatch = titleMismatch,
            htmlHasPasswordForm = hasPwd,
            htmlHasCardForm = hasCard,
            htmlExfilTargets = exfils.toList()
        )
    }

    private fun quickHeadExists(urlStr: String): Boolean? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 2000; readTimeout = 2000; requestMethod = "HEAD"
                setRequestProperty("User-Agent", "NullShield/3.8")
            }
            conn.responseCode in 200..299
        } catch (_: Exception) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun readBoundedText(conn: HttpURLConnection, maxBytes: Int): String {
        val stream = runCatching { conn.inputStream }.getOrNull() ?: return ""
        val buf = ByteArray(4096)
        val out = ByteArrayOutputStream()
        var total = 0
        stream.use { ins ->
            while (total < maxBytes) {
                val r = ins.read(buf, 0, minOf(buf.size, maxBytes - total))
                if (r <= 0) break
                out.write(buf, 0, r)
                total += r
            }
        }
        return out.toString("UTF-8")
    }

    private fun fetchDnsJson(domain: String, type: String): JSONObject? {
        return fetchJson("https://cloudflare-dns.com/dns-query?name=$domain&type=$type", acceptDnsJson = true)
    }

    private fun fetchJson(urlStr: String, acceptDnsJson: Boolean): JSONObject? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3500
                readTimeout = 3500
                instanceFollowRedirects = true
                setRequestProperty("Accept", if (acceptDnsJson) "application/dns-json" else "application/json")
                setRequestProperty("User-Agent", "NullShield/3.8")
            }
            if (conn.responseCode in 200..299) {
                JSONObject(readBoundedText(conn, 150_000))
            } else null
        } catch (_: Exception) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun extractAnswers(json: JSONObject?, types: Set<Int>): List<String> {
        val arr = json?.optJSONArray("Answer") ?: return emptyList()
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

    private fun extractMinTtl(json: JSONObject?): Int {
        val arr = json?.optJSONArray("Answer") ?: return -1
        var minTtl = Int.MAX_VALUE
        for (i in 0 until arr.length()) {
            val ttl = arr.optJSONObject(i)?.optInt("TTL", -1) ?: -1
            if (ttl > 0 && ttl < minTtl) minTtl = ttl
        }
        return if (minTtl == Int.MAX_VALUE) -1 else minTtl
    }

    private fun scoreToGrade(pts: Int): String = when {
        pts >= 92 -> "A+"
        pts >= 80 -> "A"
        pts >= 65 -> "B"
        pts >= 50 -> "C"
        pts >= 35 -> "D"
        else -> "F"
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

    private data class TrustpilotRaw(val rating: Double?, val reviewCount: Int, val status: String)
    private data class UrlscanRaw(val verdict: String, val totalScans: Int, val maliciousCount: Int, val latencyMs: Long)

    private fun fetchTrustpilotInfo(rootDomain: String): TrustpilotRaw {
        var conn: HttpURLConnection? = null
        return try {
            val encoded = URLEncoder.encode(rootDomain, "UTF-8")
            conn = (URL("https://www.trustpilot.com/review/$encoded").openConnection() as HttpURLConnection).apply {
                connectTimeout = 3200
                readTimeout = 3500
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36")
                setRequestProperty("Accept", "text/html,application/xhtml+xml")
                setRequestProperty("Accept-Language", "en-US,en;q=0.9")
            }
            val code = conn.responseCode
            if (code == 404) return TrustpilotRaw(null, 0, "NO_PROFILE")
            if (code !in 200..299) return TrustpilotRaw(null, 0, "UNAVAILABLE")

            val html = readBoundedText(conn, 240_000)
            // Extract JSON-LD aggregateRating values safely
            val ratingRegex = Regex(""""ratingValue"\s*:\s*"?([0-9]+(?:\.[0-9]+)?)"?""")
            val countRegex = Regex(""""reviewCount"\s*:\s*"?([0-9]+)"?""")
            val trustScoreRegex = Regex(""""trustScore"\s*:\s*([0-9]+(?:\.[0-9]+)?)""")
            val numReviewsRegex = Regex(""""numberOfReviews"\s*:\s*([0-9]+)""")

            val rMatch = ratingRegex.find(html) ?: trustScoreRegex.find(html)
            val cMatch = countRegex.find(html) ?: numReviewsRegex.find(html)
            val rating = rMatch?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.takeIf { it in 0.1..5.0 }
            val count = cMatch?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0

            if (rating != null) {
                TrustpilotRaw(rating, count, "VERIFIED")
            } else if (html.contains("be the first to write a review", ignoreCase = true) ||
                html.contains("hasn't received any reviews", ignoreCase = true)
            ) {
                TrustpilotRaw(null, 0, "NO_PROFILE")
            } else {
                TrustpilotRaw(null, 0, "UNAVAILABLE")
            }
        } catch (_: Exception) {
            TrustpilotRaw(null, 0, "UNAVAILABLE")
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun fetchTrancoRank(rootDomain: String): Int? {
        return try {
            val encoded = URLEncoder.encode(rootDomain, "UTF-8")
            val json = fetchJson("https://tranco-list.eu/api/ranks/domain/$encoded", acceptDnsJson = false) ?: return null
            val ranks = json.optJSONArray("ranks") ?: return null
            if (ranks.length() == 0) return null
            val latest = ranks.optJSONObject(0) ?: return null
            val rank = latest.optInt("rank", -1)
            if (rank > 0) rank else null
        } catch (_: Exception) {
            null
        }
    }

    private fun fetchUrlscanInfo(rootDomain: String): UrlscanRaw {
        val t0 = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            val q = URLEncoder.encode("domain:$rootDomain", "UTF-8")
            conn = (URL("https://urlscan.io/api/v1/search/?q=$q&size=20").openConnection() as HttpURLConnection).apply {
                connectTimeout = 3500
                readTimeout = 3500
                instanceFollowRedirects = true
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NullShield/3.10")
            }
            val code = conn.responseCode
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
            if (code !in 200..299) return UrlscanRaw("UNAVAILABLE", 0, 0, ms)
            val json = JSONObject(readBoundedText(conn, 180_000))
            val total = json.optInt("total", 0)
            val results = json.optJSONArray("results")
            if (total <= 0 || results == null || results.length() == 0) {
                return UrlscanRaw("NO_SCANS", 0, 0, ms)
            }
            var malCount = 0
            for (i in 0 until results.length()) {
                val item = results.optJSONObject(i) ?: continue
                val verdicts = item.optJSONObject("verdicts")
                val overall = verdicts?.optJSONObject("overall")
                val stats = item.optJSONObject("stats")
                if (overall?.optBoolean("malicious", false) == true || (stats?.optInt("malicious", 0) ?: 0) > 0) {
                    malCount++
                }
            }
            val verdict = if (malCount > 0) "MALICIOUS" else "CLEAN"
            UrlscanRaw(verdict, total, malCount, ms)
        } catch (_: Exception) {
            UrlscanRaw("UNAVAILABLE", 0, 0, (System.currentTimeMillis() - t0).coerceAtLeast(1L))
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

}
