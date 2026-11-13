package site.info.detector.platform.interfaces

import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.ModuleOpResult
import site.info.detector.dataClasses.ModuleStats

interface ModuleController {
    fun toggleRelay(
        running: Boolean,
        captureMode: ModuleMode,
        captureAddress: String,
    ): ModuleOpResult
    fun toggleCapture(
        running: Boolean,
        collectorMode: ModuleMode,
        collectorAddress: String,
    ): ModuleOpResult
    fun toggleCollector(
        running: Boolean,
        storageMode: ModuleMode,
        storageAddress: String,
    ): ModuleOpResult
    fun toggleStorage(running: Boolean): ModuleOpResult
    fun ensureCerts(): ModuleOpResult = ModuleOpResult(true)
    fun hasCaCert(): Boolean = true
    fun isCaInstalled(): Boolean = true
    fun installCa()
    fun takeRelayEvent(): String = ""
    fun getModuleStats(name: String): ModuleStats =
        ModuleStats()
    fun maxCaptureRelayConnections(): Int = 100
    fun maxCollectorCaptureConnections(): Int = 100
    fun maxStorageCollectorConnections(): Int = 100
    fun modulePorts(): Map<String, Int> = emptyMap()
    fun certFiles(): Map<String, String> = emptyMap()
    fun exportCaCert(): ModuleOpResult =
        ModuleOpResult(false, "не поддерживается")
    fun canExportCaCert(): Boolean = false
    fun deviceIp(): String = ""
}
