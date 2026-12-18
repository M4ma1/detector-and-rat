package com.example.detector

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.os.Process
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.media.AudioManager
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Pure detection helpers. Each returns a short human-readable block.
 * Nothing here needs a runtime permission except where noted.
 */
object Checks {

    // Installers we treat as "a real store".
    private val TRUSTED_STORES = setOf(
        "com.android.vending",            // Google Play
        "com.google.android.feedback",
        "ru.vk.store",                    // RuStore
        "com.huawei.appmarket",           // AppGallery
        "com.sec.android.app.samsungapps" // Galaxy Store
    )

    private val RISKY_PERMS = setOf(
        "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS", "android.permission.READ_PHONE_STATE",
        "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"
    )

    private const val CAP_GESTURES = AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES
    private const val CAP_CONTENT = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT
    private const val BIND_A11Y = "android.permission.BIND_ACCESSIBILITY_SERVICE"

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    // ---- 1. Enabled accessibility services (the control channel) ----
    fun accessibility(ctx: Context): String {
        val am = ctx.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val list = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        if (list.isEmpty()) return "ACCESSIBILITY: none enabled"
        val sb = StringBuilder("ACCESSIBILITY: ${list.size} enabled\n")
        for (s in list) {
            val pkg = s.resolveInfo.serviceInfo.packageName
            val caps = s.capabilities
            val gestures = caps and CAP_GESTURES != 0
            val content = caps and CAP_CONTENT != 0
            val tool = if (Build.VERSION.SDK_INT >= 34) s.isAccessibilityTool else null
            val installer = installerOf(ctx, pkg)
            val risk = gestures && (tool != true) && installer !in TRUSTED_STORES
            sb.append("  ${if (risk) "[!]" else "   "} $pkg\n")
            sb.append("       gestures=$gestures content=$content isTool=$tool installer=$installer\n")
        }
        return sb.toString().trimEnd()
    }

    // ---- 2. Call state (no permission) ----
    fun call(ctx: Context): String {
        val audio = ctx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val mode = when (audio.mode) {
            AudioManager.MODE_IN_CALL -> "MODE_IN_CALL (cellular)"
            AudioManager.MODE_IN_COMMUNICATION -> "MODE_IN_COMMUNICATION (VoIP)"
            AudioManager.MODE_RINGTONE -> "MODE_RINGTONE"
            AudioManager.MODE_NORMAL -> "MODE_NORMAL"
            else -> "mode=${audio.mode}"
        }
        return "CALL: $mode"
    }

    // ---- 3. Mic / camera in use (no permission, but anonymous) ----
    fun recordingActive(ctx: Context): String {
        val audio = ctx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val n = try { audio.activeRecordingConfigurations.size } catch (e: Exception) { -1 }
        return "MIC: ${if (n > 0) "$n active capture session(s) (app unknown)" else "idle"}"
    }

    // ---- 4. Displays (cast / mirroring) ----
    fun displays(ctx: Context): String {
        val dm = ctx.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
        val ds = dm.displays
        val extra = ds.filter { it.displayId != 0 }
        val sb = StringBuilder("DISPLAYS: ${ds.size} total")
        if (extra.isNotEmpty()) {
            sb.append(" [!] extra:")
            extra.forEach { sb.append(" id=${it.displayId}'${it.name}'") }
        }
        return sb.toString()
    }

    // ---- 5. ADB / developer mode ----
    fun adb(ctx: Context): String {
        val cr = ctx.contentResolver
        fun g(k: String) = try { Settings.Global.getInt(cr, k, 0) } catch (e: Exception) { 0 }
        val adb = g(Settings.Global.ADB_ENABLED) == 1
        val dev = g(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1
        val adbWifi = g("adb_wifi_enabled") == 1
        val flag = if (adb || adbWifi) " [!]" else ""
        return "ADB: usb=$adb wifi=$adbWifi devMode=$dev$flag"
    }

    // ---- 6. Special access: notif listeners, device admins, default SMS ----
    fun specialAccess(ctx: Context): String {
        val cr = ctx.contentResolver
        val listeners = Settings.Secure.getString(cr, "enabled_notification_listeners").orEmpty()
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admins = dpm.activeAdmins?.map { it.packageName } ?: emptyList()
        val sms = Telephony.Sms.getDefaultSmsPackage(ctx) ?: "none"
        val sb = StringBuilder("SPECIAL ACCESS\n")
        sb.append("  notif listeners: ${if (listeners.isBlank()) "none" else listeners}\n")
        sb.append("  device admins  : ${if (admins.isEmpty()) "none" else admins.joinToString()}\n")
        sb.append("  default SMS app: $sms")
        return sb.toString()
    }

    // ---- 7. Suspicious third-party apps ----
    fun suspiciousApps(ctx: Context): String {
        val pm = ctx.packageManager
        val pkgs = try {
            pm.getInstalledPackages(
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
            )
        } catch (e: Exception) { return "APPS: cannot enumerate (${e.message})" }

        val rows = ArrayList<String>()
        for (pi in pkgs) {
            val ai = pi.applicationInfo ?: continue
            if (ai.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue // third-party only
            val reqs = pi.requestedPermissions?.toSet() ?: emptySet()
            val hasA11yService = pi.services?.any { it.permission == BIND_A11Y } == true
            val declaresProjection = reqs.contains("android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION")
            val riskyNames = reqs.filter { it in RISKY_PERMS }.map { it.substringAfterLast('.') }
            val installer = installerOf(ctx, pi.packageName)
            val sideloaded = installer !in TRUSTED_STORES
            val score = (if (hasA11yService) 2 else 0) + (if (declaresProjection) 1 else 0) +
                (if (sideloaded) 1 else 0) + (if (riskyNames.size >= 2) 1 else 0)
            if (score >= 2) {
                rows.add("  [!] ${pi.packageName}\n" +
                    "       a11ySvc=$hasA11yService projection=$declaresProjection sideloaded=$sideloaded\n" +
                    "       installer=$installer\n" +
                    "       risky perms: ${if (riskyNames.isEmpty()) "none" else riskyNames.joinToString()}")
            }
        }
        return if (rows.isEmpty()) "APPS: no suspicious third-party apps"
        else "APPS: ${rows.size} flagged\n" + rows.joinToString("\n")
    }

    // ---- 8. Fingerprint one package (cert + dex hash) ----
    fun fingerprint(ctx: Context, pkg: String): String {
        val pm = ctx.packageManager
        return try {
            val ai = pm.getApplicationInfo(pkg, 0)
            val certs = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners?.map { sha256Hex(it.toByteArray()).take(16) }
                ?: emptyList()
            val dex = ZipFile(ai.sourceDir).use { z ->
                val e = z.getEntry("classes.dex") ?: return@use "no classes.dex"
                sha256Hex(z.getInputStream(e).readBytes()).take(16)
            }
            "FINGERPRINT $pkg\n  source=${ai.sourceDir}\n  cert=${certs.joinToString()}\n  dex(classes.dex)=$dex…"
        } catch (e: Exception) {
            "FINGERPRINT $pkg: not installed / unreadable"
        }
    }

    // ---- 9. Granted runtime permissions for one package ----
    fun grantedPermissions(ctx: Context, pkg: String): String {
        val pm = ctx.packageManager
        return try {
            val pi = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            val reqs = pi.requestedPermissions ?: return "PERMS $pkg: none requested"
            val flags = pi.requestedPermissionsFlags ?: IntArray(reqs.size)
            val granted = reqs.indices.filter {
                flags[it] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            }.map { reqs[it].substringAfterLast('.') }
            "PERMS $pkg: granted=${granted.joinToString().ifEmpty { "none" }}"
        } catch (e: Exception) {
            "PERMS $pkg: not installed"
        }
    }

    // ---- 10. Usage access: last opened apps + other apps' foreground services ----
    fun usage(ctx: Context): String {
        val appops = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= 29)
            appops.unsafeCheckOpNoThrow("android:get_usage_stats", Process.myUid(), ctx.packageName)
        else
            @Suppress("DEPRECATION")
            appops.checkOpNoThrow("android:get_usage_stats", Process.myUid(), ctx.packageName)
        if (mode != AppOpsManager.MODE_ALLOWED)
            return "USAGE: access not granted (tap 'Usage' to grant)"

        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val now = System.currentTimeMillis()
        val events = usm.queryEvents(now - 6L * 60 * 60_000, now) // last 6 h
        val e = UsageEvents.Event()
        val lastSeen = HashMap<String, Long>()   // package -> most recent foreground time
        val fgServices = LinkedHashSet<String>()
        while (events.getNextEvent(e)) {
            when {
                e.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND ->
                    lastSeen[e.packageName] = e.timeStamp
                Build.VERSION.SDK_INT >= 29 &&
                    e.eventType == UsageEvents.Event.FOREGROUND_SERVICE_START ->
                    fgServices.add(e.packageName)
            }
        }
        val top5 = lastSeen.entries
            .filter { it.key != ctx.packageName }
            .sortedByDescending { it.value }
            .take(5)

        val sb = StringBuilder("USAGE (last 6 h)\n")
        sb.append("  last 5 opened apps:\n")
        if (top5.isEmpty()) sb.append("    (none recorded)\n")
        else top5.forEachIndexed { i, en ->
            sb.append("    ${i + 1}. ${label(ctx, en.key)}  ${ago(now - en.value)}\n")
        }
        val others = fgServices.filter { it != ctx.packageName }
        val flag = if (others.isNotEmpty()) " [!]" else ""
        sb.append("  started a foreground service$flag: " +
            (if (others.isEmpty()) "none" else others.joinToString { label(ctx, it) }))
        return sb.toString()
    }

    private fun ago(ms: Long): String {
        val s = ms / 1000
        return if (s < 60) "${s}s ago" else "${s / 60}m ago"
    }

    private fun label(ctx: Context, pkg: String): String = try {
        val pm = ctx.packageManager
        val name = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
        if (name == pkg) pkg else "$name ($pkg)"
    } catch (e: Exception) { pkg }

    private fun installerOf(ctx: Context, pkg: String): String? {
        val pm = ctx.packageManager
        return try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
            else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
        } catch (e: Exception) { null }
    }
}
