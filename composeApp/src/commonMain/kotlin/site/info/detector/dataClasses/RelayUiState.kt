package site.info.detector.dataClasses

data class RelayUiState(
    val modules: List<ModuleConfig> = listOf(
        ModuleConfig(name = "Relay", mode = ModuleMode.LOCAL),
        ModuleConfig(name = "Capture", mode = ModuleMode.LOCAL),
        ModuleConfig(name = "Collector", mode = ModuleMode.LOCAL),
        ModuleConfig(name = "Storage", mode = ModuleMode.LOCAL),
    ),
    val caReady: Boolean = false,
    val caInstalled: Boolean = false,
    val showCertDialog: Boolean = false,
    val certError: String = "",
    val maxCaptureRelayConnections: Int = 100,
    val maxCollectorCaptureConnections: Int = 100,
    val maxStorageCollectorConnections: Int = 100,
    val modulePorts: Map<String, Int> = emptyMap(),
    val caCertName: String = "",
    val canExportCaCert: Boolean = false,
    val deviceIp: String = "",
)
