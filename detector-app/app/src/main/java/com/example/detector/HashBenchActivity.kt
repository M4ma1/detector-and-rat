package com.example.detector

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.Executors

/**
 * Runs HashBench off the UI thread and prints the timing report.
 * Summary + overall time + per-algorithm + top-10 slowest always show;
 * "Show per-app timing" expands every app's read/hash milliseconds.
 */
class HashBenchActivity : AppCompatActivity() {

    private val ui = Handler(Looper.getMainLooper())
    private val exec = Executors.newSingleThreadExecutor()
    private lateinit var out: TextView
    private lateinit var status: TextView
    private lateinit var btnRun: Button
    private lateinit var btnDetail: Button
    private var report: HashBench.Report? = null
    private var showDetail = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_hashbench)
        out = findViewById(R.id.out)
        status = findViewById(R.id.status)
        btnRun = findViewById(R.id.btnRun)
        btnDetail = findViewById(R.id.btnDetail)
        btnDetail.text = "Show per-app timing"

        btnRun.setOnClickListener { runBench() }
        btnDetail.setOnClickListener {
            showDetail = !showDetail
            btnDetail.text = if (showDetail) "Hide per-app timing" else "Show per-app timing"
            report?.let { out.text = render(it, showDetail) }
        }
    }

    override fun onDestroy() { exec.shutdownNow(); super.onDestroy() }

    private fun runBench() {
        btnRun.isEnabled = false
        status.text = "scanning..."
        out.text = ""
        exec.execute {
            val r = HashBench.run(this) { done, total ->
                if (done % 10 == 0 || done == total)
                    ui.post { status.text = "hashing $done / $total" }
            }
            ui.post {
                report = r
                status.text = "done: ${r.appsSeen} apps in ${ms(r.wallMs)} ms " +
                    "(hash ${ms(r.totalHashMs)} ms)"
                out.text = render(r, showDetail)
                btnRun.isEnabled = true
            }
        }
    }

    private fun mb(b: Long) = "%.1f MB".format(b / 1048576.0)
    private fun ms(d: Double) = "%.0f".format(d)

    private fun render(r: HashBench.Report, detail: Boolean): String {
        val sb = StringBuilder()
        sb.append("== APK HASH TIMING ==\n")
        sb.append("cert + every classes*.dex (base + feature splits), MD5/SHA-1/SHA-256\n\n")

        sb.append("apps seen    : ${r.appsSeen}\n")
        sb.append("with code    : ${r.withCode}\n")
        sb.append("codeless     : ${r.codeless}  (no dex)\n")
        sb.append("errors       : ${r.errors}\n")
        sb.append("dex files    : ${r.dexFiles}\n")
        sb.append("bytes hashed : ${mb(r.bytesHashed)}\n\n")

        val avgAll = if (r.appsSeen > 0) r.totalHashMs / r.appsSeen else 0.0
        val avgCode = if (r.withCode > 0) r.totalHashMs / r.withCode else 0.0
        sb.append("OVERALL TIME\n")
        sb.append("  hashing (CPU) : ${ms(r.totalHashMs)} ms\n")
        sb.append("  reading APKs  : ${ms(r.totalReadMs)} ms\n")
        sb.append("  wall total    : ${ms(r.wallMs)} ms\n")
        sb.append("  avg / app     : ${"%.2f".format(avgAll)} ms  (${"%.2f".format(avgCode)} ms over code apps)\n\n")

        sb.append("per-algorithm hashing (cert + dex, all apps)\n")
        for ((a, t) in r.perAlgoMs) sb.append("  ${a.padEnd(8)}: ${ms(t)} ms\n")
        sb.append("\n")

        val top = r.rows.filter { it.hashMs > 0.0 }.sortedByDescending { it.hashMs }.take(10)
        sb.append("TOP ${top.size} SLOWEST (hash)\n")
        for (row in top) {
            sb.append("  ${row.pkg}\n")
            sb.append("     dexes=${row.dexCount}  ${mb(row.dexBytes)}  " +
                "read ${ms(row.readMs)}ms  hash ${"%.1f".format(row.hashMs)}ms\n")
        }
        sb.append("\n")

        if (!detail) {
            sb.append("(tap \"Show per-app timing\" for every app)\n")
            return sb.toString()
        }

        sb.append("--- PER-APP (${r.rows.size}) ---\n\n")
        for (row in r.rows) {
            sb.append(row.pkg)
            if (row.label != row.pkg) sb.append("  \"${row.label}\"")
            sb.append("\n")
            if (row.note != null && row.dexCount == 0) {
                sb.append("   ${row.note}  (cert ${row.certBytes}B  hash ${"%.1f".format(row.hashMs)}ms)\n\n")
                continue
            }
            sb.append("   dexes=${row.dexCount}  ${mb(row.dexBytes)}  cert ${row.certBytes}B  " +
                "read ${ms(row.readMs)}ms  hash ${"%.1f".format(row.hashMs)}ms")
            if (row.note != null) sb.append("  [${row.note}]")
            sb.append("\n\n")
        }
        return sb.toString()
    }
}
