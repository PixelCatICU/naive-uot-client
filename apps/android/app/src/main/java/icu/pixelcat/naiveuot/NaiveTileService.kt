package icu.pixelcat.naiveuot

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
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
        if (NaiveVpnService.isRunning) {
            startService(Intent(this, NaiveVpnService::class.java).apply {
                action = NaiveVpnService.ACTION_STOP
            })
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                val open = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivityAndCollapse(open)
            } else {
                startForegroundService(Intent(this, NaiveVpnService::class.java).apply {
                    action = NaiveVpnService.ACTION_START
                })
            }
        }
        updateTileState()
    }

    private fun updateTileState() {
        val tile = qsTile ?: return
        tile.state = if (NaiveVpnService.isRunning) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (NaiveVpnService.isRunning) "NaiveProxy 运行中" else "NaiveProxy"
        tile.updateTile()
    }
}
