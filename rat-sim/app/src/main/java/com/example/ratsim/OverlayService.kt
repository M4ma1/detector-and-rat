package com.example.ratsim

import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.os.Build
import android.os.IBinder
import android.view.Gravity
import android.view.WindowManager
import android.widget.TextView

/** Draws a floating bubble over everything, like AnyDesk's "connected" chip. */
class OverlayService : Service() {

    private var view: TextView? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        if (view == null) {
            view = TextView(this).apply {
                text = "  RAT overlay  "
                setBackgroundColor(Color.argb(200, 200, 30, 30))
                setTextColor(Color.WHITE)
            }
            val type = if (Build.VERSION.SDK_INT >= 26)
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
            else @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE
            val lp = WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                type,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
                PixelFormat.TRANSLUCENT
            ).apply { gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL; y = 300 }
            wm.addView(view, lp)
        } else {
            wm.removeView(view); view = null; stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        view?.let { (getSystemService(Context.WINDOW_SERVICE) as WindowManager).removeView(it) }
        view = null
        super.onDestroy()
    }
}
