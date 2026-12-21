package icu.pixelcat.naiveuot

import android.Manifest
import android.app.AlertDialog
import android.app.NativeActivity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONObject
import kotlin.concurrent.thread

class MainActivity : NativeActivity() {
    companion object {
        const val EXTRA_AUTO_START_VPN = "icu.pixelcat.naiveuot.AUTO_START_VPN"
        private const val REQ_VPN_PERMISSION = 1001
        private const val REQ_POST_NOTIFICATIONS = 1002
    }

    @Volatile
    private var pendingVpnStart: Boolean = false
    private var notifPermissionPrompted: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NativeBridge.nativeAttachActivity(
            this,
            filesDir.absolutePath,
            applicationInfo.nativeLibraryDir
        )
        handleLaunchIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    override fun onDestroy() {
        NativeBridge.nativeDetachActivity(this)
        super.onDestroy()
    }

    private fun handleLaunchIntent(launchIntent: Intent?) {
        if (launchIntent?.getBooleanExtra(EXTRA_AUTO_START_VPN, false) == true) {
            launchIntent.removeExtra(EXTRA_AUTO_START_VPN)
            requestStartVpn()
        }
    }

    @Suppress("unused")
    fun requestStartVpn() {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread

            // Android 13+ (API 33+): request POST_NOTIFICATIONS once so VPN FGS notification is visible
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                !notifPermissionPrompted
            ) {
                notifPermissionPrompted = true
                pendingVpnStart = true
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQ_POST_NOTIFICATIONS
                )
                return@runOnUiThread
            }
            prepareAndStartVpn()
        }
    }

    private fun prepareAndStartVpn() {
        if (isFinishing || isDestroyed) return
        val vpnIntent = VpnService.prepare(this)
        if (vpnIntent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(vpnIntent, REQ_VPN_PERMISSION)
        } else {
            startVpnServiceNow()
        }
    }

    @Suppress("unused")
    fun requestStopVpn() {
        runOnUiThread {
            if (!NaiveVpnService.isServiceActive) return@runOnUiThread
            val stopIntent = Intent(this, NaiveVpnService::class.java).apply {
                action = NaiveVpnService.ACTION_STOP
            }
            runCatching { startService(stopIntent) }
        }
    }

    @Suppress("unused")
    fun launchQrScanner() {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val integrator = IntentIntegrator(this)
            integrator.setPrompt("扫描 PixelCatICU/forwardproxy 节点二维码")
            integrator.setBeepEnabled(false)
            integrator.setOrientationLocked(false)
            integrator.initiateScan()
        }
    }

    @Suppress("unused")
    fun launchPerAppPicker() {
        val pm = packageManager
        val selfPkg = packageName
        thread(name = "per-app-loader") {
            val installed = runCatching {
                val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledApplications(0)
                }
                apps.filter { it.packageName != selfPkg }
                    .sortedBy { pm.getApplicationLabel(it).toString().lowercase() }
            }.getOrDefault(emptyList())

            val currentJson = runCatching { JSONObject(NativeBridge.nativeGetPerAppConfigJson()) }
                .getOrDefault(JSONObject())
            val curMode = currentJson.optString("mode", "all-apps")
            val modeLabel = when (curMode) {
                "bypass-selected" -> "绕过已选"
                "proxy-only-selected" -> "仅代理已选"
                else -> "全部走规则"
            }
            val curSet = mutableSetOf<String>()
            val arr = currentJson.optJSONArray("packages")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val pkg = arr.optString(i)
                    if (pkg.isNotBlank()) curSet.add(pkg)
                }
            }

            val labels = installed.map { "${pm.getApplicationLabel(it)} (${it.packageName})" }.toTypedArray()
            val pkgs = installed.map { it.packageName }
            val checked = BooleanArray(pkgs.size) { curSet.contains(pkgs[it]) }

            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                AlertDialog.Builder(this)
                    .setTitle("分应用代理（当前：$modeLabel）")
                    .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                        checked[which] = isChecked
                    }
                    .setPositiveButton("绕过已选 App") { _, _ ->
                        val chosen = pkgs.indices.filter { checked[it] }.joinToString(",") { pkgs[it] }
                        NativeBridge.nativeOnAppsSelected("bypass-selected", chosen)
                    }
                    .setNeutralButton("仅代理已选 App") { _, _ ->
                        val chosen = pkgs.indices.filter { checked[it] }.joinToString(",") { pkgs[it] }
                        NativeBridge.nativeOnAppsSelected("proxy-only-selected", chosen)
                    }
                    .setNegativeButton("全部 App 走规则") { _, _ ->
                        NativeBridge.nativeOnAppsSelected("all-apps", "")
                    }
                    .show()
            }
        }
    }

    @Suppress("unused")
    fun triggerApkOta(downloadUrl: String) {
        ApkUpdater.downloadAndInstall(this, downloadUrl)
    }

    private fun startVpnServiceNow() {
        val svcIntent = Intent(this, NaiveVpnService::class.java).apply {
            action = NaiveVpnService.ACTION_START
        }
        startForegroundService(svcIntent)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_POST_NOTIFICATIONS && pendingVpnStart) {
            pendingVpnStart = false
            prepareAndStartVpn()
        }
    }

    @Deprecated("NativeActivity compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                startVpnServiceNow()
            } else {
                Toast.makeText(this, "未授予 VPN 权限，代理未启动", Toast.LENGTH_SHORT).show()
                NativeBridge.nativeOnVpnPermissionDenied()
            }
            return
        }
        val scanResult = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (scanResult != null && !scanResult.contents.isNullOrBlank()) {
            NativeBridge.nativeOnQrScanned(scanResult.contents)
        }
    }
}
