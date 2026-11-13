package site.info.detector.dataClasses

data class ModuleConfig(
    val name: String,
    val mode: ModuleMode = ModuleMode.LOCAL,
    val address: String = "",
    val isRunning: Boolean = false,
    val error: String = "",
    val connections: Int = 0,
    val hasExternal: Boolean = false,
)
