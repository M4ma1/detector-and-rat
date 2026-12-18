package com.example.detector

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.Signature

/**
 * In-process stand-in for the real backend. It issues a fresh nonce + a server-chosen
 * set of code regions to measure, then verifies the signed response. Nothing leaves the
 * device; every message is mirrored into Wire so you can watch the exchange.
 */
object FakeBackend {

    private class Record(
        val nonce: ByteArray, val salt: ByteArray, val offsets: IntArray,
        val amount: String, val payee: String, val issuedAt: Long
    ) { var used = false }

    private val rnd = SecureRandom()
    private val issued = HashMap<String, Record>()

    data class Challenge(
        val nonceB64: String, val saltB64: String, val offsets: IntArray,
        val txnHashHex: String, val amount: String, val payee: String
    )

    // ---- POST /attest/challenge ----
    fun challenge(amount: String, payee: String): Challenge {
        Wire.log(Wire.Dir.C2S, "POST /attest/challenge", JSONObject()
            .put("amount", amount).put("payee", payee))

        val nonce = ByteArray(16).also { rnd.nextBytes(it) }
        val salt = ByteArray(8).also { rnd.nextBytes(it) }
        val offsets = IntArray(5) { rnd.nextInt(Int.MAX_VALUE) } // server picks the regions
        val nb64 = Base64.encodeToString(nonce, Base64.NO_WRAP)
        issued[nb64] = Record(nonce, salt, offsets, amount, payee, System.currentTimeMillis())

        val txnHash = Attestation.hex(Attestation.sha256("$amount|$payee".toByteArray()))
        val msg = JSONObject()
            .put("type", "challenge")
            .put("nonce", nb64)
            .put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .put("probeOffsets", JSONArray(offsets.toList()))
            .put("txnHash", txnHash)
            .put("ttlMs", 120000)
        Wire.log(Wire.Dir.S2C, "200 OK  challenge issued", msg)
        return Challenge(nb64, Base64.encodeToString(salt, Base64.NO_WRAP), offsets, txnHash, amount, payee)
    }

    // ---- POST /attest/verify ----
    fun verify(ctx: Context, req: JSONObject): JSONObject {
        Wire.log(Wire.Dir.C2S, "POST /attest/verify", req)

        val reasons = JSONArray()
        val checks = JSONObject()
        val nb64 = req.optString("nonce")
        val rec = issued[nb64]

        val nonceFresh = rec != null && !rec.used &&
            System.currentTimeMillis() - rec.issuedAt < 120000
        checks.put("nonceFresh", nonceFresh)
        if (!nonceFresh) reasons.put("nonce missing / expired / replayed")
        rec?.used = true

        var sigValid = false
        var challengeBound = false
        var measurementMatch = false
        val hardware = req.optBoolean("hardwareBacked", false)
        checks.put("hardwareBacked", hardware)
        checks.put("securityLevel", req.optString("securityLevel"))

        if (rec != null) {
            // 1. Recompute the expected measurement from our own reference copy.
            val expected = Measure.measure(
                ctx.applicationInfo.sourceDir, rec.nonce, rec.salt, rec.offsets, tamper = false
            )
            val sent = req.optString("measurement")
            measurementMatch = expected == sent
            checks.put("measurementMatch", measurementMatch)
            if (!measurementMatch) reasons.put("code measurement != reference (tamper)")

            // 2. Transaction binding.
            val expTxn = Attestation.hex(Attestation.sha256("${rec.amount}|${rec.payee}".toByteArray()))
            val txnOk = expTxn == req.optString("txnHash")
            checks.put("txnBound", txnOk)
            if (!txnOk) reasons.put("txnHash does not match challenge")

            // 3. Verify signature over nonce|measurement|txnHash with the attested key.
            val leafB64 = req.optString("attChainLeaf", "")
            if (leafB64.isNotEmpty()) {
                try {
                    val der = Base64.decode(leafB64, Base64.NO_WRAP)
                    val cert = CertificateFactory.getInstance("X.509")
                        .generateCertificate(der.inputStream())
                    val blob = Attestation.sha256(
                        rec.nonce + sent.toByteArray() + req.optString("txnHash").toByteArray()
                    )
                    val sig = Base64.decode(req.optString("signature"), Base64.NO_WRAP)
                    sigValid = Signature.getInstance("SHA256withECDSA").run {
                        initVerify(cert.publicKey); update(blob); verify(sig)
                    }
                    // 4. Challenge binding: the attestation cert must embed our nonce.
                    challengeBound = indexOf(der, rec.nonce) >= 0
                } catch (e: Exception) {
                    reasons.put("attestation parse/verify error: ${e.message}")
                }
            } else {
                reasons.put("no attestation chain (software-only key)")
            }
        }
        checks.put("signatureValid", sigValid)
        checks.put("challengeBound", challengeBound)
        if (!sigValid) reasons.put("signature invalid")
        if (!challengeBound) reasons.put("attestation not bound to this nonce")

        // Merge the client's own local self-checks (hook/debugger) into the decision.
        val local = req.optJSONObject("localChecks")
        var localClean = true
        if (local != null) {
            val it = local.keys()
            while (it.hasNext()) {
                val k = it.next()
                if (local.optBoolean(k)) { localClean = false; reasons.put("local: $k") }
            }
        }
        checks.put("localClean", localClean)

        val decision = when {
            !nonceFresh || !sigValid || !measurementMatch -> "BLOCK"
            !challengeBound || !hardware || !localClean -> "REVIEW"
            else -> "ALLOW"
        }
        val resp = JSONObject().put("decision", decision)
            .put("checks", checks).put("reasons", reasons)
        Wire.log(Wire.Dir.S2C, "200 OK  decision: $decision", resp)
        return resp
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
