package site.info.detector.repositories

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import site.info.detector.dataClasses.ModuleConfig
import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.RelayUiState
import site.info.detector.platform.interfaces.ModuleController
import site.info.detector.repositories.interfaces.RelayRepository

class RelayRepositoryImpl(
    private val controller: ModuleController,
    private val scope: CoroutineScope
) : RelayRepository {
    private val mutableState = MutableStateFlow(RelayUiState())
    override val state: StateFlow<RelayUiState> =
        mutableState.asStateFlow()

    init {
        refreshCertState()
        mutableState.update {
            it.copy(
                maxCaptureRelayConnections =
                    runCatching {
                        controller.maxCaptureRelayConnections()
                    }.getOrDefault(100),
                maxCollectorCaptureConnections =
                    runCatching {
                        controller.maxCollectorCaptureConnections()
                    }.getOrDefault(100),
                maxStorageCollectorConnections =
                    runCatching {
                        controller.maxStorageCollectorConnections()
                    }.getOrDefault(100),
                modulePorts = runCatching {
                    controller.modulePorts()
                }.getOrDefault(emptyMap()),
                caCertName = runCatching {
                    controller.certFiles()["caCert"]
                }.getOrNull().takeUnless { it.isNullOrBlank() }
                    ?: "",
                canExportCaCert = runCatching {
                    controller.canExportCaCert()
                }.getOrDefault(false),
                deviceIp = runCatching {
                    controller.deviceIp()
                }.getOrDefault(""),
            )
        }
    }

    override suspend fun setModuleMode(index: Int, mode: ModuleMode) {
        val currentModules = mutableState.value.modules
        val old = currentModules.getOrNull(index) ?: return
        if (old.mode == mode) return
        val toStop = (0..index)
            .mapNotNull { i -> currentModules.getOrNull(i) }
            .filter { m ->
                val running =
                    m.mode == ModuleMode.LOCAL && m.isRunning
                val force =
                    m.name == "Capture" &&
                        m.name == old.name &&
                        mode == ModuleMode.NETWORK
                running || force
            }
            .map { it.name }
        for (name in toStop) {
            stopModuleByName(name)
        }
        mutableState.update { current ->
            val modules = current.modules.toMutableList()
            if (index !in modules.indices) return@update current
            if (modules[index].mode == mode) return@update current
            modules[index] = modules[index].copy(
                mode = mode,
                isRunning = false,
                error = "",
                address = if (mode == ModuleMode.LOCAL) {
                    ""
                } else {
                    modules[index].address
                },
            )
            current.copy(modules = modules)
        }
    }

    override fun updateModuleAddress(index: Int, address: String) {
        mutableState.update { current ->
            val modules = current.modules.toMutableList()
            if (index !in modules.indices) return@update current
            modules[index] = modules[index].copy(
                address = address,
                error = "",
            )
            current.copy(modules = modules)
        }
    }

    override suspend fun toggleModule(index: Int) {
        val modules = mutableState.value.modules
        val module = modules.getOrNull(index) ?: return
        if (module.isRunning) {
            stopModule(index)
            return
        }
        if (module.mode == ModuleMode.NETWORK) {
            val deviceIp = runCatching { controller.deviceIp() }
                .getOrDefault("")
            mutableState.update { current ->
                val list = current.modules.toMutableList()
                if (index !in list.indices) return@update current
                list[index] = list[index].copy(
                    isRunning = true,
                    error = "",
                )
                current.copy(modules = list)
            }
            return
        }
        if (module.name == "Capture") {
            val caInstalled = withContext(Dispatchers.Default) {
                controller.isCaInstalled()
            }
            if (!caInstalled) {
                refreshCertState()
                mutableState.update { it.copy(showCertDialog = true) }
                return
            }
        }
        val res = withContext(Dispatchers.Default) {
            startModule(index, modules)
        }
        mutableState.update { current ->
            val list = current.modules.toMutableList()
            if (index !in list.indices) return@update current
            list[index] = list[index].copy(
                isRunning = res.ok,
                error = res.error,
            )
            current.copy(modules = list)
        }
    }

    override fun refreshCertState() {
        scope.launch {
            val (hasCert, installed) =
                withContext(Dispatchers.Default) {
                    val has = runCatching {
                        controller.hasCaCert()
                    }.getOrDefault(false)
                    val inst = runCatching {
                        controller.isCaInstalled()
                    }.getOrDefault(false)
                    has to inst
                }
            mutableState.update {
                it.copy(
                    caReady = hasCert,
                    caInstalled = installed,
                )
            }
        }
    }

    override fun dismissCertDialog() {
        mutableState.update { it.copy(showCertDialog = false) }
    }

    override suspend fun generateCerts() {
        val res = withContext(Dispatchers.Default) {
            controller.ensureCerts()
        }
        mutableState.update {
            it.copy(
                certError = res.error,
                caReady = res.ok || it.caReady,
            )
        }
        refreshCertState()
    }

    override fun installCa() {
        controller.installCa()
        refreshCertState()
    }

    override fun exportCaCert() {
        scope.launch {
            val res = withContext(Dispatchers.Default) {
                controller.exportCaCert()
            }
            mutableState.update {
                it.copy(
                    certError = if (res.ok) "" else res.error,
                )
            }
        }
    }

    override fun pollRelayEvent() {
        scope.launch {
            val (msg, stats) = withContext(Dispatchers.Default) {
                val msg = runCatching { controller.takeRelayEvent() }
                    .getOrDefault("")
                val stats = listOf("Capture", "Collector", "Storage")
                    .associateWith { name ->
                        runCatching { controller.getModuleStats(name) }
                            .getOrDefault(
                                site.info.detector.dataClasses.ModuleStats(),
                            )
                    }
                msg to stats
            }
            val deviceIp = runCatching { controller.deviceIp() }
                .getOrDefault("")
            mutableState.update { current ->
                val list = current.modules.toMutableList()
                for (i in list.indices) {
                    val m = list[i]
                    if (m.name == "Relay") {
                        list[i] = if (msg.isNotBlank()) {
                            m.copy(error = msg)
                        } else if (m.isRunning) {
                            m.copy(error = "")
                        } else {
                            m
                        }
                    } else {
                        val s = stats[m.name]
                        val running = m.isRunning &&
                            m.mode == ModuleMode.LOCAL
                        list[i] = m.copy(
                            connections = if (running) {
                                s?.connections ?: 0
                            } else {
                                0
                            },
                            hasExternal = running &&
                                (s?.external ?: false),
                        )
                    }
                }
                current.copy(
                    modules = list,
                    deviceIp = deviceIp,
                )
            }
        }
    }

    private fun startModule(
        index: Int,
        modules: List<ModuleConfig>,
    ) = when (modules[index].name) {
        "Relay" -> controller.toggleRelay(
            false,
            modules.modeOf("Capture"),
            modules.addressOf("Capture"),
        )

        "Capture" -> controller.toggleCapture(
            false,
            modules.modeOf("Collector"),
            modules.addressOf("Collector"),
        )

        "Collector" -> controller.toggleCollector(
            false,
            modules.modeOf("Storage"),
            modules.addressOf("Storage"),
        )

        "Storage" -> controller.toggleStorage(false)
        else -> site.info.detector.dataClasses.ModuleOpResult(
            false,
            "неизвестный модуль",
        )
    }

    private suspend fun stopModuleByName(name: String) {
        val index = mutableState.value.modules
            .indexOfFirst { it.name == name }
        if (index >= 0) {
            stopModule(index)
        }
    }

    private suspend fun stopModule(index: Int) {
        val modules = mutableState.value.modules
        val module = modules.getOrNull(index) ?: return
        if (module.mode == ModuleMode.NETWORK) {
            val deviceIp = runCatching { controller.deviceIp() }
                .getOrDefault("")
            mutableState.update { current ->
                val list = current.modules.toMutableList()
                if (index !in list.indices) return@update current
                list[index] = list[index].copy(
                    isRunning = false,
                    error = "",
                )
                current.copy(modules = list)
            }
            return
        }
        val res = withContext(Dispatchers.Default) {
            when (module.name) {
                "Relay" -> controller.toggleRelay(
                    true,
                    modules.modeOf("Capture"),
                    modules.addressOf("Capture"),
                )

                "Capture" -> controller.toggleCapture(
                    true,
                    modules.modeOf("Collector"),
                    modules.addressOf("Collector"),
                )

                "Collector" -> controller.toggleCollector(
                    true,
                    modules.modeOf("Storage"),
                    modules.addressOf("Storage"),
                )

                "Storage" -> controller.toggleStorage(true)
                else -> site.info.detector.dataClasses.ModuleOpResult(
                    false,
                    "неизвестный модуль",
                )
            }
        }
        mutableState.update { current ->
            val list = current.modules.toMutableList()
            if (index !in list.indices) return@update current
            list[index] = list[index].copy(
                isRunning = false,
                error = res.error,
            )
            current.copy(modules = list)
        }
    }

    private fun List<ModuleConfig>.modeOf(name: String) =
        first { it.name == name }.mode
    private fun List<ModuleConfig>.addressOf(name: String) =
        first { it.name == name }.address
}
