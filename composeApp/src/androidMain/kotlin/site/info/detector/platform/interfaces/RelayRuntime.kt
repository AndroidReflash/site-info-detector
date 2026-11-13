package site.info.detector.platform.interfaces

import android.net.VpnService
import site.info.detector.dataClasses.ModuleOpResult

interface RelayRuntime {
    fun start(captureAddr: String): ModuleOpResult
    fun stop()
    fun startInService(
        service: VpnService,
        captureAddr: String,
    ): ModuleOpResult
    fun completeStart(result: ModuleOpResult)
    fun stopInService()
}
