package com.example.ratsim

import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.Button
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private var capturing = false

    private val projectionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK && res.data != null) {
            val svc = Intent(this, CaptureService::class.java)
                .putExtra("code", res.resultCode)
                .putExtra("data", res.data)
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc) else startService(svc)
            capturing = true
            status.text = "status: screen capture STARTED"
        } else {
            status.text = "status: capture consent denied"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)

        findViewById<Button>(R.id.btnUsage).setOnClickListener {
            startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
        }

        findViewById<Button>(R.id.btnA11y).setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        findViewById<Button>(R.id.btnInject).setOnClickListener {
            if (RatAccessibilityService.instance == null) {
                status.text = "status: enable 'RAT Input' in Accessibility first"
                return@setOnClickListener
            }
            status.text = "status: injecting tap in 5s — switch to Detector now"
            Handler(Looper.getMainLooper()).postDelayed({
                val dm = resources.displayMetrics
                RatAccessibilityService.instance?.injectTap(dm.widthPixels / 2f, dm.heightPixels / 2f)
            }, 5000)
        }

        findViewById<Button>(R.id.btnOverlay).setOnClickListener {
            if (!Settings.canDrawOverlays(this)) {
                startActivity(
                    Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
                )
                status.text = "status: grant 'draw over other apps', then tap again"
            } else {
                startService(Intent(this, OverlayService::class.java))
                status.text = "status: overlay toggled"
            }
        }

        findViewById<Button>(R.id.btnDecoy).setOnClickListener {
            if (!Settings.canDrawOverlays(this)) {
                startActivity(
                    Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
                )
                status.text = "status: grant 'draw over other apps', then tap again"
            } else {
                status.text = if (RatAccessibilityService.instance == null)
                    "status: decoy up; enable 'RAT Input' a11y for the hidden taps"
                else
                    "status: decoy up - fake update over hidden injected taps"
                startService(Intent(this, DecoyOverlayService::class.java))
            }
        }

        findViewById<Button>(R.id.btnCapture).setOnClickListener {
            if (capturing) {
                startService(Intent(this, CaptureService::class.java).setAction("STOP"))
                capturing = false
                status.text = "status: screen capture STOPPED"
            } else {
                val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                projectionLauncher.launch(mpm.createScreenCaptureIntent())
            }
        }
    }
}
