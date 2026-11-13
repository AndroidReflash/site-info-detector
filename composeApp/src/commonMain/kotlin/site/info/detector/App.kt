package site.info.detector

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.graphics.Color
import site.info.detector.composeScreens.relay.RelayScreen
import site.info.detector.viewModels.RelayViewModel

@Composable
fun App(
    viewModel: RelayViewModel,
    onExportCaCert: () -> Unit = viewModel::onExportCaCert,
) {
    val state by viewModel.state.collectAsState()

    val colorScheme = darkColorScheme(
        background = Color.Black,
        surface = Color.Black,
        onBackground = Color.White,
        onSurface = Color.White,
        primary = Color.White,
        onPrimary = Color.Black,
    )

    MaterialTheme(colorScheme = colorScheme) {
        RelayScreen(
            state = state,
            onModuleModeChange = viewModel::onModuleModeChange,
            onModuleAddressChange = viewModel::onModuleAddressChange,
            onModulePowerClick = viewModel::onModulePowerClick,
            onGenerateCerts = viewModel::onGenerateCerts,
            onInstallCa = viewModel::onInstallCa,
            onCheckCert = viewModel::refreshCertState,
            onDismissCertDialog = viewModel::dismissCertDialog,
            onExportCaCert = onExportCaCert,
            onPollRelayEvent = viewModel::pollRelayEvent,
        )
    }
}
