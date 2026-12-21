package icu.pixelcat.naiveuot

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class NaiveVpnService : VpnService() {
    companion object {
        const val ACTION_START = "icu.pixelcat.naiveuot.START"
        const val ACTION_STOP = "icu.pixelcat.naiveuot.STOP"
        private const val CHANNEL_ID = "naive_uot_vpn"
        private const val NOTIFY_ID = 101

        @Volatile
        var isRunning: Boolean = false

        @Volatile
        var isServiceActive: Boolean = false
    }

    private val vpnExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "naive-vpn-lifecycle").apply { isDaemon = true }
    }
    private val tunLock = Any()
    private val latestGeneration = AtomicLong(0L)
    private val stopRequested = AtomicBoolean(false)
    private val cleanedUp = AtomicBoolean(false)
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val gen = latestGeneration.incrementAndGet()
                stopRequested.set(true)
                if (!isServiceActive) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                vpnExecutor.execute { stopVpnForRequest(gen, startId) }
                return START_NOT_STICKY
            }
            else -> {
                val gen = latestGeneration.incrementAndGet()
                stopRequested.set(false)
                isServiceActive = true
                ensureNotificationChannel()
                startForegroundCompat(buildNotification("NaiveProxy + UoT 正在启动..."))
                vpnExecutor.execute { startVpnInternal(gen, startId) }
                return START_STICKY
            }
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFY_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFY_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        runCatching {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIFY_ID, buildNotification(text))
        }
    }

    private fun teardownExistingTun() {
        runCatching { NativeBridge.nativeStopTunEngine() }
        synchronized(tunLock) {
            runCatching { tunInterface?.close() }
            tunInterface = null
        }
    }

    private fun hasActiveTun(): Boolean = synchronized(tunLock) { tunInterface != null }

    private fun startVpnInternal(gen: Long, startId: Int) {
        if (latestGeneration.get() != gen || stopRequested.get()) {
            return
        }

        // Reset cleanedUp on the serialized executor thread so stale stops can never race it
        cleanedUp.set(false)

        // Clean up any previous TUN session before establishing a new interface
        teardownExistingTun()

        val rawCfg = runCatching {
            NativeBridge.nativeGetVpnConfigJson(filesDir.absolutePath)
        }.getOrDefault("{}")
        val cfgObj = runCatching { JSONObject(rawCfg) }.getOrDefault(JSONObject())
        val ipv6Enabled = cfgObj.optBoolean("ipv6", true)
        val mtu = cfgObj.optInt("tun_mtu", 1500).coerceIn(1280, 9000)
        val activeNode = cfgObj.optString("active_node", "").trim()
        val perAppObj = cfgObj.optJSONObject("per_app")

        val builder = Builder()
            .setSession("NaiveProxy UoT")
            .setMtu(mtu)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")

        if (ipv6Enabled) {
            builder
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Apply Per-App rules WITHOUT mixing addAllowedApplication and addDisallowedApplication
        applyPerAppRules(builder, perAppObj)

        val pfd = runCatching { builder.establish() }.getOrNull() ?: run {
            if (latestGeneration.get() == gen) {
                finalizeStop(stopStartId = startId)
            }
            return
        }
        synchronized(tunLock) {
            tunInterface = pfd
        }

        if (latestGeneration.get() != gen || stopRequested.get()) {
            teardownExistingTun()
            return
        }

        val naiveBin = File(applicationInfo.nativeLibraryDir, "libnaive.so").absolutePath
        val rc = runCatching {
            NativeBridge.nativeStartTunEngine(pfd.fd, filesDir.absolutePath, naiveBin)
        }.getOrDefault(-1)

        if (rc == 0 && latestGeneration.get() == gen && !stopRequested.get()) {
            isRunning = true
            val statusText = if (activeNode.isNotEmpty()) {
                "运行中 · $activeNode"
            } else {
                "NaiveProxy + UoT 正在运行"
            }
            updateNotification(statusText)
            NaiveTileService.requestTileRefresh(this)
        } else {
            teardownExistingTun()
            if (latestGeneration.get() == gen) {
                finalizeStop(stopStartId = startId)
            }
        }
    }

    private fun applyPerAppRules(builder: Builder, perAppObj: JSONObject?) {
        val mode = perAppObj?.optString("mode", "all-apps") ?: "all-apps"
        val arr = perAppObj?.optJSONArray("packages")

        if (mode == "proxy-only-selected" && arr != null) {
            var addedAllowed = 0
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i).trim()
                if (pkg.isNotEmpty() && pkg != packageName) {
                    if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                        addedAllowed++
                    }
                }
            }
            if (addedAllowed > 0) {
                // Our own app is automatically excluded because only selected apps are allowed
                return
            }
        }

        // Anti-loop: our own app's libnaive.so & direct Rust sockets bypass the VPN TUN
        runCatching { builder.addDisallowedApplication(packageName) }

        if (mode == "bypass-selected" && arr != null) {
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i).trim()
                if (pkg.isNotEmpty() && pkg != packageName) {
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
        }
    }

    private fun stopVpnForRequest(gen: Long, startId: Int) {
        // Ignore stale stop if a newer ACTION_START has already superseded it
        if (latestGeneration.get() != gen || !stopRequested.get()) {
            return
        }
        finalizeStop(stopStartId = startId)
    }

    private fun finalizeStop(stopStartId: Int?) {
        val alreadyCleaned = cleanedUp.getAndSet(true)
        if (alreadyCleaned && !hasActiveTun()) {
            return
        }
        isRunning = false
        isServiceActive = false
        teardownExistingTun()
        NaiveTileService.requestTileRefresh(this)
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        if (stopStartId != null) {
            if (stopStartId >= 0) {
                stopSelf(stopStartId)
            } else {
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        val gen = latestGeneration.incrementAndGet()
        stopRequested.set(true)
        vpnExecutor.execute {
            if (latestGeneration.get() == gen && stopRequested.get()) {
                finalizeStop(stopStartId = -1)
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        latestGeneration.incrementAndGet()
        stopRequested.set(true)
        finalizeStop(stopStartId = null)
        vpnExecutor.shutdown()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(
            CHANNEL_ID,
            "NaiveProxy UoT VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(text: String): Notification {
        val openActivityIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            openActivityIntent,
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
