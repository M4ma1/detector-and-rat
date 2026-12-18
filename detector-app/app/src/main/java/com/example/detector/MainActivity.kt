package com.example.detector

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.hardware.camera2.CameraManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.InputDevice
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.Button
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import java.util.concurrent.Executors
import java.util.function.Consumer

class MainActivity : AppCompatActivity() {

    // Auto-inspect this package if present (the RAT simulator).
    private val watchPkg = "com.example.ratsim"

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var report: TextView
    private lateinit var tapArea: TextView
    private lateinit var scroller: ScrollView
    private var lastReport: String = ""

    private var secure = false
    private var lastTouch = "no touch yet"
    @Volatile private var screenRecording: Boolean? = null   // null = unknown (pre-API35)
    @Volatile private var cameraInUse = false

    // FLAG_IS_ACCESSIBILITY_EVENT is @hide in the SDK; the raw bit is 0x800.
    private val FLAG_A11Y = 0x800

    private val recordingCallback = Consumer<Int> { state ->
        screenRecording = (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
    }

    private val cameraCallback = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(cameraId: String) { cameraInUse = true }
        override fun onCameraAvailable(cameraId: String) { cameraInUse = false }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        report = findViewById(R.id.report)
        tapArea = findViewById(R.id.tapArea)
        scroller = findViewById(R.id.scroller)

        findViewById<Button>(R.id.btnSecure).setOnClickListener {
            secure = !secure
            if (secure) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        findViewById<Button>(R.id.btnA11y).setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        findViewById<Button>(R.id.btnUsage).setOnClickListener {
            startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
        }
        findViewById<Button>(R.id.btnPhone).setOnClickListener {
            ActivityCompat.requestPermissions(
                this, arrayOf(Manifest.permission.READ_PHONE_STATE), 1
            )
        }

        findViewById<Button>(R.id.btnIntegrity).setOnClickListener {
            startActivity(Intent(this, IntegrityActivity::class.java))
        }
        findViewById<Button>(R.id.btnHash).setOnClickListener {
            startActivity(Intent(this, HashBenchActivity::class.java))
        }

        val cm = getSystemService(CAMERA_SERVICE) as CameraManager
        cm.registerAvailabilityCallback(cameraCallback, ui)
    }

    override fun onStart() {
        super.onStart()
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                val initial = windowManager.addScreenRecordingCallback(
                    Executors.newSingleThreadExecutor(), recordingCallback
                )
                screenRecording = (initial == WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
            } catch (e: Throwable) { screenRecording = null }
        }
        pump()
    }

    override fun onStop() {
        super.onStop()
        ui.removeCallbacksAndMessages(null)
        if (Build.VERSION.SDK_INT >= 35) {
            try { windowManager.removeScreenRecordingCallback(recordingCallback) } catch (_: Throwable) {}
        }
    }

    private fun pump() {
        refresh()
        ui.postDelayed({ pump() }, 1000)
    }

    private val RED = 0xFFCC2222.toInt()

    // Colour flag markers everywhere, and 'true' inside the flagged APPS block.
    private fun colorize(text: String): CharSequence {
        val sp = SpannableStringBuilder(text)
        markAll(sp, text, "[!]", 0, text.length)
        val start = text.indexOf("APPS:")
        if (start >= 0) {
            var end = text.indexOf("\n\nFINGERPRINT", start)
            if (end < 0) end = text.length
            markAll(sp, text, "true", start, end)
        }
        return sp
    }

    private fun markAll(sp: SpannableStringBuilder, text: String, token: String, from: Int, to: Int) {
        var i = text.indexOf(token, from)
        while (i in 0 until to) {
            sp.setSpan(ForegroundColorSpan(RED), i, i + token.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            i = text.indexOf(token, i + token.length)
        }
    }

    // Every touch that reaches this window passes here first.
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val devId = ev.deviceId
        val dev = InputDevice.getDevice(devId)
        val virtual = dev?.isVirtual ?: true
        val a11yBit = (ev.flags and FLAG_A11Y) != 0
        val obscured = (ev.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0
        val partObscured = if (Build.VERSION.SDK_INT >= 29)
            (ev.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0 else false
        // deviceId/virtual is the hardware truth: a real finger has a real,
        // non-virtual touchscreen device; a dispatchGesture tap is virtual (id <= 0).
        // The 0x800 a11y bit only means the touch came via the accessibility input
        // path -- once a gesture-capable a11y service (incl. TalkBack) is active, even
        // real finger touches carry it, so it corroborates but must not decide alone.
        val injected = devId <= 0 || dev == null || virtual
        val verdict = when {
            injected -> "INJECTED"
            a11yBit  -> "real finger (via a11y path)"
            else     -> "real finger"
        }
        lastTouch = "$verdict  devId=$devId virtual=$virtual a11yBit=$a11yBit " +
            "obscured=${obscured || partObscured} pressure=%.2f".format(ev.pressure)
        tapArea.text = lastTouch
        tapArea.setBackgroundColor(if (injected) 0xFFCC2222.toInt() else 0xFF2277AA.toInt())
        return super.dispatchTouchEvent(ev)
    }

    private fun refresh() {
        val phoneGranted = ActivityCompat.checkSelfPermission(
            this, Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED

        val rec = when (screenRecording) {
            true -> "VISIBLE [!] our window is being recorded/shared"
            false -> "not recorded"
            null -> if (Build.VERSION.SDK_INT >= 35) "unknown" else "n/a (needs Android 15)"
        }

        val sb = StringBuilder()
        sb.append("== LIVE SIGNALS ==  (refresh 1s)\n\n")
        sb.append("FLAG_SECURE on this screen: $secure\n")
        sb.append("SCREEN RECORDING: $rec\n")
        sb.append("CAMERA: ${if (cameraInUse) "in use by some app [!]" else "idle"}\n")
        sb.append("READ_PHONE_STATE granted: $phoneGranted\n\n")
        sb.append(Checks.call(this)).append("\n")
        sb.append(Checks.recordingActive(this)).append("\n")
        sb.append(Checks.displays(this)).append("\n")
        sb.append(Checks.adb(this)).append("\n\n")
        sb.append(Checks.accessibility(this)).append("\n\n")
        sb.append(Checks.specialAccess(this)).append("\n\n")
        sb.append(Checks.usage(this)).append("\n\n")
        sb.append(Checks.suspiciousApps(this)).append("\n\n")
        sb.append(Checks.fingerprint(this, watchPkg)).append("\n")
        sb.append(Checks.grantedPermissions(this, watchPkg)).append("\n")
        val text = sb.toString()
        if (text != lastReport) {
            lastReport = text
            val y = scroller.scrollY
            report.text = colorize(text)
            scroller.post { scroller.scrollTo(0, y) }
        }
    }
}
