package icu.pixelcat.naiveuot

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class NaiveTileService : TileService() {
    companion object {
        fun requestTileRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, NaiveTileService::class.java))
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        updateTileState()
    }

    override fun onClick() {
        super.onClick()
        if (NaiveVpnService.isRunning || NaiveVpnService.isServiceActive) {
            runCatching {
                startService(Intent(this, NaiveVpnService::class.java).apply {
                    action = NaiveVpnService.ACTION_STOP
                })
            }
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                launchMainActivityForVpn()
            } else {
                val started = runCatching {
                    startForegroundService(Intent(this, NaiveVpnService::class.java).apply {
                        action = NaiveVpnService.ACTION_START
                    })
                }.isSuccess
                if (!started) {
                    launchMainActivityForVpn()
                }
            }
        }
        updateTileState()
    }

    private fun launchMainActivityForVpn() {
        val open = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(MainActivity.EXTRA_AUTO_START_VPN, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                0,
                open,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(open)
        }
    }

    private fun updateTileState() {
        val tile = qsTile ?: return
        val active = NaiveVpnService.isRunning
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "NaiveProxy"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) "运行中" else "已停止"
        }
        tile.updateTile()
    }
}
