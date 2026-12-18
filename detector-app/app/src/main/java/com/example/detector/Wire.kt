package com.example.detector

import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Captures the simulated client<->backend traffic and renders it as an HTML transcript. */
object Wire {

    enum class Dir { C2S, S2C, NOTE }

    data class Entry(val t: Long, val dir: Dir, val line: String, val body: String?)

    private val entries = ArrayList<Entry>()
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    @Synchronized fun clear() { entries.clear() }

    @Synchronized fun log(dir: Dir, line: String, body: JSONObject? = null) {
        entries.add(Entry(System.currentTimeMillis(), dir, line, body?.toString(2)))
    }

    @Synchronized fun html(): String {
        val sb = StringBuilder()
        sb.append("""
            <html><head><meta name='viewport' content='width=device-width,initial-scale=1'>
            <style>
              body{background:#0d1117;color:#c9d1d9;font-family:monospace;font-size:12px;margin:0;padding:8px}
              .row{margin:6px 0;border-left:3px solid #30363d;padding:4px 8px}
              .c2s{border-color:#58a6ff}.s2c{border-color:#3fb950}.note{border-color:#8b949e}
              .hdr{font-weight:bold}
              .c2s .hdr{color:#58a6ff}.s2c .hdr{color:#3fb950}.note .hdr{color:#8b949e}
              .t{color:#6e7681;font-size:10px}
              pre{white-space:pre-wrap;word-break:break-all;margin:4px 0 0;color:#c9d1d9}
              .ALLOW{color:#3fb950;font-weight:bold}.REVIEW{color:#d29922;font-weight:bold}
              .BLOCK{color:#f85149;font-weight:bold}
            </style></head><body>
        """.trimIndent())
        if (entries.isEmpty()) sb.append("<div class='note'>No traffic yet. Press PAY or ITERABLE.</div>")
        for (e in entries) {
            val cls = when (e.dir) { Dir.C2S -> "c2s"; Dir.S2C -> "s2c"; Dir.NOTE -> "note" }
            val arrow = when (e.dir) { Dir.C2S -> "APP → BACKEND"; Dir.S2C -> "BACKEND → APP"; Dir.NOTE -> "" }
            var line = esc(e.line)
            for (v in listOf("ALLOW", "REVIEW", "BLOCK"))
                line = line.replace(v, "<span class='$v'>$v</span>")
            sb.append("<div class='row $cls'>")
            sb.append("<div class='t'>${fmt.format(Date(e.t))} &nbsp; $arrow</div>")
            sb.append("<div class='hdr'>$line</div>")
            if (e.body != null) sb.append("<pre>${esc(e.body)}</pre>")
            sb.append("</div>")
        }
        sb.append("</body></html>")
        return sb.toString()
    }

    private fun esc(s: String) =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
}
