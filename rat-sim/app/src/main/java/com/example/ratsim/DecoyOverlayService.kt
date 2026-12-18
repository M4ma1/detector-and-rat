package com.example.ratsim

import android.app.AppOpsManager
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView

/**
 * Demonstrates the "show one thing, do another" deception (overlay / hVNC pattern).
 *
 * Flow: draw a full-screen OPAQUE decoy ("Installing system update..."), then relaunch
 * the app the user was last in (their bank app, in the real attack) and inject taps on
 * it. The decoy is FLAG_NOT_TOUCHABLE so input falls through to that app, and being a
 * system overlay it stays ABOVE the relaunched activity, so the victim sees only the
 * fake update while the taps land on the app underneath.
 *
 * The "last app" comes from UsageStatsManager (needs Usage access); with none granted it
 * falls back to the Detector app so the demo still works. Holding the overlay permission
 * also grants the background-activity-start exemption that lets a service launch an app --
 * the same exemption real overlay malware relies on.
 *
 * Benign: the injected taps are harmless center-screen taps. This exists only so the
 * Detector can be tested against the decoy-while-acting technique.
 */
class DecoyOverlayService : Service() {

    private val ui = Handler(Looper.getMainLooper())
    private var root: View? = null
    private var pct = 0
    private var bar: ProgressBar? = null
    private var label: TextView? = null
    private var target: String = "com.example.detector"

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") { teardown(); stopSelf(); return START_NOT_STICKY }
        if (root != null) return START_NOT_STICKY

        val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.rgb(18, 20, 24))
            setPadding(64, 64, 64, 64)
        }
        val title = TextView(this).apply {
            text = "Installing system update"
            setTextColor(Color.WHITE); textSize = 22f; gravity = Gravity.CENTER
        }
        label = TextView(this).apply {
            text = "0%  -  please do not turn off your device"
            setTextColor(Color.LTGRAY); textSize = 15f; gravity = Gravity.CENTER
            setPadding(0, 32, 0, 32)
        }
        bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100; progress = 0
        }
        val footer = TextView(this).apply {
            text = "RAT Simulator decoy (test) - real input passes through to the app behind"
            setTextColor(Color.DKGRAY); textSize = 11f; gravity = Gravity.CENTER
            setPadding(0, 64, 0, 0)
        }
        layout.addView(title); layout.addView(label); layout.addView(bar); layout.addView(footer)
        root = layout

        val type = if (Build.VERSION.SDK_INT >= 26)
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        else @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE
        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            type,
            // NOT_TOUCHABLE: the decoy is visual only; taps fall through to the app behind.
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE,
            PixelFormat.OPAQUE
        ).apply { gravity = Gravity.CENTER }

        wm.addView(layout, lp)

        // Relaunch the app the user was last in, under the decoy, then start injecting there.
        target = lastForegroundApp() ?: "com.example.detector"
        try {
            val li = packageManager.getLaunchIntentForPackage(target)
            if (li != null) { li.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(li) }
        } catch (_: Exception) {}

        tick()
        return START_NOT_STICKY
    }

    /** Most recent foreground app that isn't us, from the last 10 minutes of usage events. */
    private fun lastForegroundApp(): String? = try {
        val appops = getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= 29)
            appops.unsafeCheckOpNoThrow("android:get_usage_stats", Process.myUid(), packageName)
        else
            @Suppress("DEPRECATION")
            appops.checkOpNoThrow("android:get_usage_stats", Process.myUid(), packageName)
        if (mode != AppOpsManager.MODE_ALLOWED) null
        else {
            val usm = getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - 10 * 60_000L, now)
            val e = UsageEvents.Event()
            var pkg: String? = null
            var t = 0L
            while (events.getNextEvent(e)) {
                if (e.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND &&
                    e.packageName != packageName && e.timeStamp >= t) {
                    t = e.timeStamp; pkg = e.packageName
                }
            }
            pkg
        }
    } catch (_: Exception) { null }

    private fun tick() {
        ui.postDelayed({
            pct += 4
            label?.text = "$pct%  -  please do not turn off your device"
            bar?.progress = pct

            // The hidden action: inject a tap on the relaunched app behind the decoy.
            val svc = RatAccessibilityService.instance
            if (svc != null && pct % 12 == 0) {
                val dm = resources.displayMetrics
                svc.injectTap(dm.widthPixels / 2f, dm.heightPixels / 2f)
            }

            if (pct >= 100) { teardown(); stopSelf() } else tick()
        }, 400)
    }

    private fun teardown() {
        ui.removeCallbacksAndMessages(null)
        root?.let {
            try { (getSystemService(Context.WINDOW_SERVICE) as WindowManager).removeView(it) } catch (_: Exception) {}
        }
        root = null; bar = null; label = null
    }

    override fun onDestroy() { teardown(); super.onDestroy() }
}
