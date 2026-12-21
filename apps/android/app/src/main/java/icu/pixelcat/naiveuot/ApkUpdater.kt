package icu.pixelcat.naiveuot

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.Toast
import androidx.core.content.FileProvider
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

object ApkUpdater {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val downloading = AtomicBoolean(false)

    private fun showToast(context: Context, message: String) {
        mainHandler.post {
            Toast.makeText(context, message, Toast.LENGTH_LONG).show()
        }
    }

    fun downloadAndInstall(context: Context, downloadUrl: String) {
        val appContext = context.applicationContext
        val trimmed = downloadUrl.trim()
        val parsedUri = runCatching { Uri.parse(trimmed) }.getOrNull()
        if (parsedUri == null ||
            !parsedUri.scheme.equals("https", ignoreCase = true) ||
            parsedUri.host.isNullOrBlank()
        ) {
            showToast(appContext, "更新链接无效：仅允许 HTTPS 安全地址")
            return
        }

        // Non-APK links (e.g., GitHub Releases webpage fallback) open directly in browser
        if (parsedUri.path?.lowercase()?.endsWith(".apk") != true) {
            val browserIntent = Intent(Intent.ACTION_VIEW, parsedUri).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (runCatching { appContext.startActivity(browserIntent) }.isFailure) {
                showToast(appContext, "无法打开浏览器访问更新页面")
            }
            return
        }

        // Android 8+ (API 26+): ensure user granted "Install unknown apps" permission first
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !appContext.packageManager.canRequestPackageInstalls()
        ) {
            showToast(appContext, "请先授予「安装未知应用」权限，授权后再次点击更新")
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${appContext.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { appContext.startActivity(settingsIntent) }
            return
        }

        if (!downloading.compareAndSet(false, true)) {
            showToast(appContext, "已有更新任务正在下载中，请稍候...")
            return
        }

        thread(name = "apk-ota-downloader") {
            val otaDir = File(appContext.cacheDir, "ota").apply { mkdirs() }
            val tmpFile = File(otaDir, "naive-uot-update.apk.tmp")
            val apkFile = File(otaDir, "naive-uot-update.apk")
            try {
                downloadHttpsFollowingRedirects(trimmed, tmpFile)

                if (!isValidApkZip(tmpFile)) {
                    tmpFile.delete()
                    showToast(appContext, "下载失败：返回内容不是有效的 APK 安装包")
                    return@thread
                }

                if (apkFile.exists()) apkFile.delete()
                if (!tmpFile.renameTo(apkFile)) {
                    tmpFile.copyTo(apkFile, overwrite = true)
                    tmpFile.delete()
                }

                val uri = FileProvider.getUriForFile(
                    appContext,
                    "${appContext.packageName}.fileprovider",
                    apkFile
                )
                val installIntent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                mainHandler.post {
                    if (runCatching { appContext.startActivity(installIntent) }.isFailure) {
                        Toast.makeText(appContext, "无法唤起系统安装器", Toast.LENGTH_LONG).show()
                    }
                }
            } catch (e: Exception) {
                tmpFile.delete()
                showToast(appContext, "APK 下载失败：${e.message ?: e.javaClass.simpleName}")
            } finally {
                downloading.set(false)
            }
        }
    }

    private fun downloadHttpsFollowingRedirects(initialUrl: String, destFile: File) {
        var currentUrl = initialUrl
        for (hop in 0 until 6) {
            val url = URL(currentUrl)
            if (!url.protocol.equals("https", ignoreCase = true)) {
                throw IllegalArgumentException("拒绝非 HTTPS 重定向")
            }
            val conn = (url.openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 15_000
                readTimeout = 60_000
                setRequestProperty("User-Agent", "naive-uot-client/1.0")
            }
            try {
                val code = conn.responseCode
                if (code in 301..303 || code == 307 || code == 308) {
                    val loc = conn.getHeaderField("Location")
                        ?: throw IllegalStateException("重定向缺少 Location 头")
                    currentUrl = URL(url, loc).toString()
                    continue
                }
                if (code !in 200..299) {
                    throw IllegalStateException("服务器返回 HTTP $code")
                }
                val contentType = conn.contentType?.lowercase().orEmpty()
                if (contentType.contains("text/html")) {
                    throw IllegalStateException("服务器返回网页而非 APK 文件")
                }
                conn.inputStream.use { input ->
                    destFile.outputStream().use { output -> input.copyTo(output) }
                }
                return
            } finally {
                conn.disconnect()
            }
        }
        throw IllegalStateException("重定向次数过多")
    }

    private fun isValidApkZip(file: File): Boolean {
        if (!file.isFile || file.length() < 4) return false
        val header = ByteArray(4)
        file.inputStream().use { if (it.read(header) != 4) return false }
        // Standard ZIP / APK local file header signature: "PK\x03\x04"
        return header[0] == 0x50.toByte() &&
            header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() &&
            header[3] == 0x04.toByte()
    }
}
