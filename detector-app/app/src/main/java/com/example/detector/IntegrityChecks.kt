package com.example.detector

import android.content.Context
import android.os.Build
import android.os.Debug
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Local, continuous self-protection checks. Each returns true when something
 * SUSPICIOUS is found. In production these belong in native code reached through
 * raw syscalls; here they are JVM-level so the demo builds without the NDK.
 */
object IntegrityChecks {

    @Volatile private var enrolledSelfHash: String? = null

    fun runAll(ctx: Context): LinkedHashMap<String, Boolean> {
        val r = LinkedHashMap<String, Boolean>()
        r["fridaPresent"] = fridaPresent()
        r["debuggerAttached"] = debugger()
        r["hookFramework"] = hookFramework()
        r["emulator"] = emulator()
        r["selfChecksumDrift"] = selfChecksumDrift(ctx)
        return r
    }

    private fun fridaPresent(): Boolean {
        try {
            val maps = File("/proc/self/maps").readText().lowercase()
            if (listOf("frida", "gum-js", "linjector", "gadget").any { maps.contains(it) }) return true
        } catch (_: Exception) {}
        // Default Frida gadget control port.
        try {
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", 27042), 120); return true }
        } catch (_: Exception) {}
        try {
            File("/proc/self/task").listFiles()?.forEach { t ->
                val comm = File(t, "comm").readText().trim().lowercase()
                if (comm.startsWith("gum") || comm == "gmain" || comm.contains("frida")) return true
            }
        } catch (_: Exception) {}
        return false
    }

    private fun debugger(): Boolean {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true
        return try {
            File("/proc/self/status").readLines()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(":")?.trim()?.toIntOrNull()?.let { it != 0 } ?: false
        } catch (_: Exception) { false }
    }

    private fun hookFramework(): Boolean {
        for (c in listOf(
            "de.robv.android.xposed.XposedBridge",
            "org.lsposed.lspd.core.Main",
            "com.saurik.substrate.MS"
        )) try { Class.forName(c); return true } catch (_: Throwable) {}
        return try {
            throw Exception("stack")
        } catch (e: Exception) {
            e.stackTrace.any {
                it.className.contains("xposed", true) || it.className.contains("lsp", true)
            }
        }
    }

    private fun emulator(): Boolean {
        val f = (Build.FINGERPRINT + Build.HARDWARE + Build.PRODUCT + Build.MODEL).lowercase()
        return listOf("generic", "emulator", "goldfish", "ranchu", "sdk_gphone", "vbox").any { f.contains(it) }
    }

    /** Recompute a fixed-salt hash of code regions and compare to the first value seen. */
    private fun selfChecksumDrift(ctx: Context): Boolean {
        val salt = byteArrayOf(0x53, 0x44, 0x4b) // "SDK"
        val offsets = intArrayOf(0, 0x1000, 0x4000, 0x8000, 0x10000)
        val h = Measure.measure(ctx.applicationInfo.sourceDir, salt, salt, offsets, tamper = false)
        val first = enrolledSelfHash
        if (first == null) { enrolledSelfHash = h; return false }
        return h != first
    }
}
