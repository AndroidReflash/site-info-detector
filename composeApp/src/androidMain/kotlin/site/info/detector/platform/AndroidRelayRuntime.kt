package site.info.detector.platform

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import site.info.detector.RelayForegroundService
import site.info.detector.dataClasses.ModuleOpResult
import site.info.detector.platform.interfaces.BridgeProvider
import site.info.detector.platform.interfaces.RelayRuntime
import uniffi.android_bridge.DetectorBridge
import uniffi.android_bridge.SocketProtector
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

class AndroidRelayRuntime(
    private val appContext: Context,
    private val bridgeProvider: BridgeProvider,
) : RelayRuntime {
    private var tunInterface: ParcelFileDescriptor? = null
    @Volatile
    private var startResult: CompletableFuture<ModuleOpResult>? = null
    private val bridge: DetectorBridge get() = bridgeProvider.bridge

    override fun start(captureAddr: String): ModuleOpResult {
        stop()
        val prepare = VpnService.prepare(appContext)
        if (prepare != null) {
            val intent = Intent(
                appContext,
                site.info.detector.MainActivity::class.java,
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra("vpn_prepare", true)
                putExtra(
                    RelayForegroundService.EXTRA_CAPTURE_ADDR,
                    captureAddr,
                )
            }
            appContext.startActivity(intent)
            return ModuleOpResult(
                false,
                "разрешите VPN и включите Relay снова",
            )
        }
        val future = CompletableFuture<ModuleOpResult>()
        startResult = future
        val intent = Intent(
            appContext,
            RelayForegroundService::class.java,
        ).apply {
            action = RelayForegroundService.ACTION_START
            putExtra(
                RelayForegroundService.EXTRA_CAPTURE_ADDR,
                captureAddr,
            )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
        return try {
            future.get(20, TimeUnit.SECONDS)
        } catch (e: TimeoutException) {
            stop()
            ModuleOpResult(false, "таймаут запуска Relay")
        } catch (e: Exception) {
            ModuleOpResult(false, e.message ?: "ошибка запуска Relay")
        } finally {
            startResult = null
        }
    }

    override fun completeStart(result: ModuleOpResult) {
        startResult?.complete(result)
    }

    override fun stop() {
        val intent = Intent(
            appContext,
            RelayForegroundService::class.java,
        ).apply {
            action = RelayForegroundService.ACTION_STOP
        }
        appContext.startService(intent)
    }

    override fun startInService(
        service: VpnService,
        captureAddr: String,
    ): ModuleOpResult {
        stopInService()
        val caPem = readCaPem()
        if (caPem.isBlank()) {
            return ModuleOpResult(
                false,
                "нет ${bridge.certFiles().caCert}: сначала запустите Capture",
            )
        }
        val tun = bridge.tunConfig()
        val unspecified = bridge.unspecifiedIpv4()
        val builder = service.Builder()
            .setSession("Site Info Detector")
            .addAddress(tun.address, tun.prefixLen.toInt())
            .addRoute(unspecified, 0)
            .setMtu(tun.mtu.toInt())
        try {
            builder.addDisallowedApplication(appContext.packageName)
        } catch (_: Exception) {
        }
        val pfd = builder.establish() ?: return ModuleOpResult(
            false,
            "не удалось поднять VPN",
        )
        tunInterface = pfd
        val device =
            "android ${Build.VERSION.RELEASE}/" +
                "${Build.MANUFACTURER} ${Build.MODEL}"
        val protector = object : SocketProtector {
            override fun protect(fd: Int): Boolean =
                service.protect(fd)
        }
        val res = bridge.startRelay(
            pfd.detachFd(),
            captureAddr,
            caPem,
            device,
            protector,
        )
        if (!res.ok) {
            try { pfd.close() } catch (_: Exception) {}
            tunInterface = null
            return ModuleOpResult(false, res.error)
        }
        return ModuleOpResult(true)
    }

    override fun stopInService() {
        try { bridge.stopRelay() } catch (_: Exception) {}
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null
    }

    private fun readCaPem(): String {
        val certs = bridge.certFiles()
        val file = File(
            File(appContext.filesDir, certs.certDir),
            certs.caCert,
        )
        return if (file.exists()) file.readText() else ""
    }
}
