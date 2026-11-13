package site.info.detector

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import site.info.detector.dataClasses.ModuleOpResult
import site.info.detector.platform.interfaces.RelayRuntime
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class RelayForegroundService : VpnService() {

    interface RuntimeOwner {
        val relayRuntimeForService: RelayRuntime
    }

    private val worker: ExecutorService =
        Executors.newSingleThreadExecutor()
    @Volatile private var destroyed = false

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager =
                getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    CHANNEL_NAME,
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                worker.execute {
                    runtime().stopInService()
                    if (stopSelfResult(startId)) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val addr = intent.getStringExtra(
                    EXTRA_CAPTURE_ADDR,
                ) ?: localCaptureAddr()
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    notification(),
                    if (
                        Build.VERSION.SDK_INT >=
                        Build.VERSION_CODES.Q
                    ) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                    } else {
                        0
                    },
                )
                worker.execute {
                    if (destroyed) return@execute
                    val res = try {
                        runtime().startInService(this, addr)
                    } catch (e: Exception) {
                        ModuleOpResult(
                            false,
                            e.message ?: "ошибка запуска Relay",
                        )
                    }
                    runtime().completeStart(res)
                    if (!res.ok && stopSelfResult(startId)) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                    }
                }
            }
        }
        return START_STICKY
    }

    private fun runtime(): RelayRuntime =
        (application as? RuntimeOwner)?.relayRuntimeForService
            ?: error(
                "Application must implement " +
                    "RelayForegroundService.RuntimeOwner",
            )

    private fun localCaptureAddr(): String {
        val app = application as? DetectorApplication
            ?: error("Application must be DetectorApplication")
        return app.localCaptureAddr()
    }

    override fun onDestroy() {
        destroyed = true
        worker.execute { runtime().stopInService() }
        worker.shutdown()
        super.onDestroy()
    }

    override fun onRevoke() {
        worker.execute { runtime().stopInService() }
        super.onRevoke()
    }

    override fun onBind(intent: Intent?): IBinder? =
        super.onBind(intent)

    private fun notification(): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Site Info Detector")
            .setContentText("Relay running")
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setOngoing(true)
            .build()

    companion object {
        const val ACTION_START =
            "site.info.detector.action.START_RELAY"
        const val ACTION_STOP = "site.info.detector.action.STOP_RELAY"
        const val EXTRA_CAPTURE_ADDR = "capture_addr"
        private const val CHANNEL_ID = "relay_foreground"
        private const val CHANNEL_NAME = "Relay"
        private const val NOTIFICATION_ID = 1

        // start/stop driven by AndroidRelayRuntime/ModuleController.
    }
}
