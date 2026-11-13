package site.info.detector.viewModels

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.RelayUiState
import site.info.detector.repositories.interfaces.RelayRepository

class RelayViewModel(
    private val repository: RelayRepository
) : ViewModel() {
    val state: StateFlow<RelayUiState> = repository.state

    fun onModuleModeChange(index: Int, mode: ModuleMode) {
        viewModelScope.launch {
            repository.setModuleMode(index, mode)
        }
    }

    fun onModuleAddressChange(index: Int, address: String) {
        repository.updateModuleAddress(index, address)
    }

    fun onModulePowerClick(index: Int) {
        viewModelScope.launch { repository.toggleModule(index) }
    }

    fun refreshCertState() = repository.refreshCertState()

    fun dismissCertDialog() = repository.dismissCertDialog()

    fun onGenerateCerts() {
        viewModelScope.launch { repository.generateCerts() }
    }

    fun onInstallCa() = repository.installCa()

    fun onExportCaCert() = repository.exportCaCert()

    fun pollRelayEvent() = repository.pollRelayEvent()
}
