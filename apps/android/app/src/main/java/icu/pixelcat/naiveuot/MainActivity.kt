package icu.pixelcat.naiveuot

import android.app.AlertDialog
import android.app.NativeActivity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONObject

class MainActivity : NativeActivity() {
    companion object {
        private const val REQ_VPN_PERMISSION = 1001
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NativeBridge.nativeAttachActivity(
            this,
            filesDir.absolutePath,
            applicationInfo.nativeLibraryDir
        )
    }

    @Suppress("unused")
    fun requestStartVpn() {
        runOnUiThread {
            val intent = VpnService.prepare(this)
            if (intent != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQ_VPN_PERMISSION)
            } else {
                startVpnServiceNow()
            }
        }
    }

    @Suppress("unused")
    fun requestStopVpn() {
        runOnUiThread {
            val intent = Intent(this, NaiveVpnService::class.java).apply {
                action = NaiveVpnService.ACTION_STOP
            }
            startService(intent)
        }
    }

    @Suppress("unused")
    fun launchQrScanner() {
        runOnUiThread {
            val integrator = IntentIntegrator(this)
            integrator.setPrompt("扫描 PixelCatICU/forwardproxy 节点二维码")
            integrator.setBeepEnabled(false)
            integrator.setOrientationLocked(false)
            integrator.initiateScan()
        }
    }

    @Suppress("unused")
    fun launchPerAppPicker() {
        runOnUiThread {
            val pm = packageManager
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { it.packageName != packageName }
                .sortedBy { pm.getApplicationLabel(it).toString().lowercase() }

            val currentJson = runCatching { JSONObject(NativeBridge.nativeGetPerAppConfigJson()) }
                .getOrDefault(JSONObject())
            val curMode = currentJson.optString("mode", "bypass-selected")
            val curSet = mutableSetOf<String>()
            val arr = currentJson.optJSONArray("packages")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    curSet.add(arr.optString(i))
                }
            }

            val labels = installed.map { "${pm.getApplicationLabel(it)} (${it.packageName})" }.toTypedArray()
            val pkgs = installed.map { it.packageName }
            val checked = BooleanArray(pkgs.size) { curSet.contains(pkgs[it]) }

            AlertDialog.Builder(this)
                .setTitle("分应用代理选择（勾选需要绕过或仅代理的 App）")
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

    @Suppress("unused")
    fun triggerApkOta(downloadUrl: String) {
        ApkUpdater.downloadAndInstall(this, downloadUrl)
    }

    private fun startVpnServiceNow() {
        val intent = Intent(this, NaiveVpnService::class.java).apply {
            action = NaiveVpnService.ACTION_START
        }
        startForegroundService(intent)
    }

    @Deprecated("NativeActivity compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMISSION && resultCode == RESULT_OK) {
            startVpnServiceNow()
            return
        }
        val scanResult = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (scanResult != null && !scanResult.contents.isNullOrBlank()) {
            NativeBridge.nativeOnQrScanned(scanResult.contents)
        }
    }
}
