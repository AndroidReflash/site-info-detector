package site.info.detector

import android.app.Application
import org.koin.android.ext.koin.androidContext
import site.info.detector.di.androidModule
import site.info.detector.di.initKoin
import site.info.detector.platform.AndroidBridgeProvider
import site.info.detector.platform.AndroidRelayRuntime
import site.info.detector.platform.interfaces.RelayRuntime

class DetectorApplication :
    Application(),
    RelayForegroundService.RuntimeOwner {
    val bridgeProvider = AndroidBridgeProvider()
    val relayRuntime = AndroidRelayRuntime(this, bridgeProvider)
    override val relayRuntimeForService: RelayRuntime
        get() = relayRuntime

    fun localCaptureAddr(): String =
        "${bridgeProvider.bridge.loopbackIpv4()}:${bridgeProvider.bridge.modulePorts().capture}"

    override fun onCreate() {
        super.onCreate()
        initKoin(listOf(androidModule)) {
            androidContext(this@DetectorApplication)
        }
    }
}
