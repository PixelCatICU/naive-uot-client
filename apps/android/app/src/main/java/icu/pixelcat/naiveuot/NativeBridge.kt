package icu.pixelcat.naiveuot

import android.app.Activity

object NativeBridge {
    init {
        System.loadLibrary("naive_android")
    }

    external fun nativeAttachActivity(activity: Activity, dataDir: String, nativeLibDir: String)
    external fun nativeDetachActivity(activity: Activity)
    external fun nativeStartTunEngine(tunFd: Int, dataDir: String, naiveBin: String): Int
    external fun nativeStopTunEngine()
    external fun nativeGetPerAppConfigJson(): String
    external fun nativeGetVpnConfigJson(dataDir: String): String
    external fun nativeOnQrScanned(content: String)
    external fun nativeOnAppsSelected(mode: String, csvPackages: String)
    external fun nativeOnVpnPermissionDenied()
}
