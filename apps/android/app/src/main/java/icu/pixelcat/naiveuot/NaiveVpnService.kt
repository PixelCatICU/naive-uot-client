package icu.pixelcat.naiveuot

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.File

class NaiveVpnService : VpnService() {
    companion object {
        const val ACTION_START = "icu.pixelcat.naiveuot.START"
        const val ACTION_STOP = "icu.pixelcat.naiveuot.STOP"
        private const val CHANNEL_ID = "naive_uot_vpn"
        private const val NOTIFY_ID = 101

        @Volatile
        var isRunning: Boolean = false
    }

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> {
                startVpn()
                return START_STICKY
            }
        }
    }

    private fun startVpn() {
        ensureNotificationChannel()
        startForeground(NOTIFY_ID, buildNotification("NaiveProxy + UoT 正在运行"))

        tunInterface?.close()
        val builder = Builder()
            .setSession("NaiveProxy UoT")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("::", 0)
            .addDnsServer("172.19.0.2")

        // Critical anti-loop: our own app's libnaive.so & direct Rust sockets bypass the VPN TUN
        runCatching { builder.addDisallowedApplication(packageName) }

        // Apply user Per-App Split Tunneling policy
        applyPerAppRules(builder)

        val pfd = builder.establish() ?: run {
            stopVpn()
            return
        }
        tunInterface = pfd

        val naiveBin = File(applicationInfo.nativeLibraryDir, "libnaive.so").absolutePath
        val rc = NativeBridge.nativeStartTunEngine(pfd.fd, filesDir.absolutePath, naiveBin)
        if (rc == 0) {
            isRunning = true
            NaiveTileService.requestTileRefresh(this)
        } else {
            stopVpn()
        }
    }

    private fun applyPerAppRules(builder: Builder) {
        val raw = runCatching { NativeBridge.nativeGetPerAppConfigJson() }.getOrDefault("{}")
        val obj = runCatching { JSONObject(raw) }.getOrDefault(JSONObject())
        val mode = obj.optString("mode", "all-apps")
        val arr = obj.optJSONArray("packages") ?: return

        when (mode) {
            "bypass-selected" -> {
                for (i in 0 until arr.length()) {
                    val pkg = arr.optString(i)
                    if (pkg.isNotBlank()) runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            "proxy-only-selected" -> {
                for (i in 0 until arr.length()) {
                    val pkg = arr.optString(i)
                    if (pkg.isNotBlank() && pkg != packageName) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
        }
    }

    private fun stopVpn() {
        isRunning = false
        runCatching { NativeBridge.nativeStopTunEngine() }
        runCatching { tunInterface?.close() }
        tunInterface = null
        NaiveTileService.requestTileRefresh(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(CHANNEL_ID, "NaiveProxy UoT VPN", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, NaiveVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("NaiveProxy UoT")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "关闭", stopIntent).build())
            .setOngoing(true)
            .build()
    }
}
