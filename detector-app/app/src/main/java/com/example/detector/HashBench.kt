package com.example.detector

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Timing benchmark: how long does it take to hash the signing certificate and
 * every classes*.dex of each installed app?
 *
 * Input per app (the threat-IOC inputs we settled on):
 *   - signing certificate (signingInfo.apkContentsSigners[0])
 *   - every classes*.dex found in base.apk AND in feature splits (splitSourceDirs)
 * Algorithms: MD5, SHA-1, SHA-256 over each of those byte blobs.
 *
 * We throw the resulting digests away — only the time matters here. We also keep
 * read time (I/O) and hash time (CPU) apart, because on a real device the I/O of
 * pulling each dex off disk is usually the wall you hit first, not the maths.
 */
object HashBench {

    val ALGOS = listOf("MD5", "SHA-1", "SHA-256")
    private const val MAX_DEX = 96L * 1024 * 1024
    private val DEX_RE = Regex("^classes\\d*\\.dex$")

    data class AppRow(
        val pkg: String,
        val label: String,
        val dexCount: Int,
        val dexBytes: Long,
        val certBytes: Int,
        val readMs: Double,   // pulling cert + all dex off disk
        val hashMs: Double,   // MD5+SHA-1+SHA-256 over cert + all dex
        val note: String?
    )

    data class Report(
        val rows: List<AppRow>,
        val appsSeen: Int,
        val withCode: Int,
        val codeless: Int,
        val errors: Int,
        val dexFiles: Int,
        val totalReadMs: Double,
        val totalHashMs: Double,
        val wallMs: Double,
        val bytesHashed: Long,
        val perAlgoMs: LinkedHashMap<String, Double>
    )

    private class Src(val name: String, val path: String)

    fun run(ctx: Context, progress: (Int, Int) -> Unit): Report {
        val pm = ctx.packageManager
        val apps = pm.getInstalledApplications(0).sortedBy { it.packageName }
        val rows = ArrayList<AppRow>(apps.size)
        val perAlgo = LinkedHashMap<String, Double>().apply { ALGOS.forEach { put(it, 0.0) } }

        var totalRead = 0.0
        var totalHash = 0.0
        var bytes = 0L
        var withCode = 0
        var codeless = 0
        var errors = 0
        var dexFiles = 0
        val wall0 = System.nanoTime()

        for ((i, ai) in apps.withIndex()) {
            progress(i + 1, apps.size)
            try {
                // ---- read phase (I/O): cert + every classes*.dex across base + splits ----
                val tr = System.nanoTime()
                val cert = certBytes(pm, ai.packageName)

                val srcs = ArrayList<Src>()
                ai.sourceDir?.let { srcs.add(Src("base", it)) }
                ai.splitSourceDirs?.let { dirs ->
                    val names = ai.splitNames
                    for (j in dirs.indices) srcs.add(Src(names?.getOrNull(j) ?: "split", dirs[j]))
                }

                val dexBlobs = ArrayList<ByteArray>()
                var note: String? = null
                for (s in srcs) {
                    try {
                        ZipFile(s.path).use { z ->
                            val en = z.entries()
                            while (en.hasMoreElements()) {
                                val e = en.nextElement()
                                if (DEX_RE.matches(e.name)) {
                                    if (e.size > MAX_DEX) { note = "a dex >96MB skipped"; continue }
                                    dexBlobs.add(z.getInputStream(e).readBytes())
                                }
                            }
                        }
                    } catch (_: Throwable) { /* unreadable split/apk — skip it */ }
                }
                val readMs = (System.nanoTime() - tr) / 1e6

                // ---- hash phase (CPU): digests discarded, only time kept ----
                var hashMs = 0.0
                if (cert != null) hashMs += hashAll(cert, perAlgo)
                var dexBytes = 0L
                for (d in dexBlobs) {
                    hashMs += hashAll(d, perAlgo)
                    dexBytes += d.size.toLong()
                    dexFiles++
                }

                if (dexBlobs.isEmpty() && note == null) note = "no classes.dex"
                if (dexBlobs.isNotEmpty()) withCode++ else codeless++

                totalRead += readMs
                totalHash += hashMs
                bytes += (cert?.size ?: 0) + dexBytes
                rows.add(AppRow(ai.packageName, label(pm, ai), dexBlobs.size, dexBytes,
                    cert?.size ?: 0, readMs, hashMs, note))
            } catch (e: Throwable) {
                errors++
                rows.add(AppRow(ai.packageName, ai.packageName, 0, 0L, 0, 0.0, 0.0,
                    "error: ${e.javaClass.simpleName}"))
            }
        }

        val wallMs = (System.nanoTime() - wall0) / 1e6
        return Report(rows, rows.size, withCode, codeless, errors, dexFiles,
            totalRead, totalHash, wallMs, bytes, perAlgo)
    }

    /** MD5 + SHA-1 + SHA-256 over [b]; accrues per-algo time; returns total ms. Digest discarded. */
    private fun hashAll(b: ByteArray, perAlgo: LinkedHashMap<String, Double>): Double {
        var total = 0.0
        for (algo in ALGOS) {
            val md = MessageDigest.getInstance(algo)
            val t = System.nanoTime()
            md.digest(b)
            val d = (System.nanoTime() - t) / 1e6
            perAlgo[algo] = (perAlgo[algo] ?: 0.0) + d
            total += d
        }
        return total
    }

    private fun certBytes(pm: PackageManager, pkg: String): ByteArray? = try {
        if (Build.VERSION.SDK_INT >= 28) {
            val pi: PackageInfo = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            pi.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            val pi: PackageInfo = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            pi.signatures?.firstOrNull()?.toByteArray()
        }
    } catch (_: Throwable) { null }

    private fun label(pm: PackageManager, ai: ApplicationInfo): String =
        try { pm.getApplicationLabel(ai).toString() } catch (_: Throwable) { ai.packageName }
}
