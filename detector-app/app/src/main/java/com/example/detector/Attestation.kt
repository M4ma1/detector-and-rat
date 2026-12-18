package com.example.detector

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.RandomAccessFile
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature

/** Server-seeded measurement of the app's own code (APK regions chosen by the nonce). */
object Measure {
    private const val WINDOW = 4096

    fun measure(sourceDir: String, nonce: ByteArray, salt: ByteArray, offsets: IntArray, tamper: Boolean): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(nonce); md.update(salt)
        RandomAccessFile(sourceDir, "r").use { raf ->
            val len = raf.length()
            val buf = ByteArray(WINDOW)
            for (off in offsets) {
                val pos = (off.toLong() and 0x7fffffff) % maxOf(1L, len - WINDOW)
                raf.seek(pos)
                val n = raf.read(buf)
                if (n > 0) md.update(buf, 0, n)
            }
        }
        if (tamper) md.update(0xFF.toByte()) // simulate one patched byte in the running image
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

object Attestation {

    data class Signed(
        val leafB64: String?, val signatureB64: String,
        val hardwareBacked: Boolean, val securityLevel: String, val chainLen: Int
    )

    /** Generate a fresh Keystore key whose attestation embeds [nonce], then sign [data] with it. */
    fun signWithAttestation(nonce: ByteArray, data: ByteArray): Signed {
        val alias = "attest_demo"
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try { ks.deleteEntry(alias) } catch (_: Exception) {}

        val kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
        )
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(nonce)
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()

        val priv = ks.getKey(alias, null) as PrivateKey
        val chain = try { ks.getCertificateChain(alias) } catch (e: Exception) { null }
        val leaf = chain?.firstOrNull()?.encoded?.let { Base64.encodeToString(it, Base64.NO_WRAP) }

        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(priv); update(data); sign()
        }

        var hw = false
        var level = "software"
        try {
            val info = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore")
                .getKeySpec(priv, KeyInfo::class.java)
            @Suppress("DEPRECATION")
            hw = info.isInsideSecureHardware
            level = if (android.os.Build.VERSION.SDK_INT >= 31) secLevel(info.securityLevel)
                    else if (hw) "TEE" else "software"
        } catch (_: Exception) {}

        return Signed(leaf, Base64.encodeToString(sig, Base64.NO_WRAP), hw, level, chain?.size ?: 0)
    }

    private fun secLevel(v: Int): String = when (v) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
        else -> "unknown"
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    fun certDigest(ctx: Context): String = try {
        val pm = ctx.packageManager
        val sigs = pm.getPackageInfo(
            ctx.packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        ).signingInfo?.apkContentsSigners
        sigs?.firstOrNull()?.let { hex(sha256(it.toByteArray())).take(16) } ?: "none"
    } catch (e: Exception) { "err" }
}
