package site.info.detector.repositories.interfaces

import kotlinx.coroutines.flow.StateFlow
import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.RelayUiState

interface RelayRepository {
    val state: StateFlow<RelayUiState>

    suspend fun setModuleMode(index: Int, mode: ModuleMode)

    fun updateModuleAddress(index: Int, address: String)

    suspend fun toggleModule(index: Int)

    fun refreshCertState()

    fun dismissCertDialog()

    suspend fun generateCerts()

    fun installCa()

    fun exportCaCert()

    fun pollRelayEvent()
}
