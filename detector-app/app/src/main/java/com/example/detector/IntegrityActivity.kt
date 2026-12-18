package com.example.detector

import android.os.Bundle
import android.util.Base64
import android.webkit.WebView
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.util.concurrent.Executors

class IntegrityActivity : AppCompatActivity() {

    private val io = Executors.newSingleThreadExecutor()
    private lateinit var wire: WebView
    private lateinit var status: TextView
    @Volatile private var looping = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_integrity)
        wire = findViewById(R.id.wire)
        status = findViewById(R.id.status)
        render()

        findViewById<Button>(R.id.btnPay).setOnClickListener { pay() }
        findViewById<Button>(R.id.btnIterable).setOnClickListener { toggleLoop(it as Button) }
    }

    override fun onDestroy() { looping = false; io.shutdownNow(); super.onDestroy() }

    private fun render() {
        val html = Wire.html()
        runOnUiThread { wire.loadDataWithBaseURL(null, html, "text/html", "utf-8", null) }
    }

    private fun pay() {
        val amount = findViewById<EditText>(R.id.amount).text.toString()
        val payee = findViewById<EditText>(R.id.payee).text.toString()
        val useMeasure = findViewById<CheckBox>(R.id.cbMeasure).isChecked
        val useAttest = findViewById<CheckBox>(R.id.cbAttest).isChecked
        val useLocal = findViewById<CheckBox>(R.id.cbLocal).isChecked
        val tamper = findViewById<CheckBox>(R.id.cbTamper).isChecked

        status.text = "running PAY..."
        io.execute {
            Wire.clear()
            Wire.log(Wire.Dir.NOTE, "PAY tapped — enabled: " +
                "measure=$useMeasure attest=$useAttest self=$useLocal tamper=$tamper")
            render()

            val ch = FakeBackend.challenge(amount, payee)
            render()

            val nonce = Base64.decode(ch.nonceB64, Base64.NO_WRAP)
            val salt = Base64.decode(ch.saltB64, Base64.NO_WRAP)

            val measurement = if (useMeasure)
                Measure.measure(applicationInfo.sourceDir, nonce, salt, ch.offsets, tamper)
            else ""

            val req = JSONObject()
                .put("nonce", ch.nonceB64)
                .put("txnHash", ch.txnHashHex)
                .put("measurement", measurement)
                .put("certDigest", Attestation.certDigest(this))

            if (useAttest) {
                val blob = Attestation.sha256(
                    nonce + measurement.toByteArray() + ch.txnHashHex.toByteArray()
                )
                val signed = Attestation.signWithAttestation(nonce, blob)
                req.put("attChainLeaf", signed.leafB64 ?: "")
                    .put("signature", signed.signatureB64)
                    .put("hardwareBacked", signed.hardwareBacked)
                    .put("securityLevel", signed.securityLevel)
                    .put("attChainLen", signed.chainLen)
            }

            if (useLocal) {
                val local = JSONObject()
                IntegrityChecks.runAll(this).forEach { (k, v) -> local.put(k, v) }
                req.put("localChecks", local)
            }

            val resp = FakeBackend.verify(this, req)
            render()
            runOnUiThread { status.text = "PAY decision: ${resp.optString("decision")}" }
        }
    }

    private fun toggleLoop(btn: Button) {
        if (looping) { looping = false; btn.text = "ITERABLE (self-check loop)"; return }
        looping = true
        btn.text = "STOP loop"
        status.text = "self-check loop running..."
        io.execute {
            var i = 0
            while (looping) {
                i++
                val local = JSONObject()
                val results = IntegrityChecks.runAll(this)
                results.forEach { (k, v) -> local.put(k, v) }
                val dirty = results.values.any { it }
                Wire.log(Wire.Dir.C2S, "POST /attest/heartbeat #$i",
                    JSONObject().put("checks", local))
                Wire.log(Wire.Dir.S2C, "200 OK  " + if (dirty) "BLOCK (local tamper signal)" else "clean",
                    JSONObject().put("ok", !dirty))
                render()
                runOnUiThread {
                    status.text = "loop #$i: " + if (dirty) "SUSPICIOUS" else "clean"
                }
                try { Thread.sleep(1500) } catch (e: InterruptedException) { break }
            }
        }
    }
}
