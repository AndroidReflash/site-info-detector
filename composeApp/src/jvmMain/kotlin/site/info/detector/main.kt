package site.info.detector

import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import org.koin.compose.koinInject
import site.info.detector.di.initKoin
import site.info.detector.di.jvmModule
import site.info.detector.viewModels.RelayViewModel

fun main() {
    initKoin(listOf(jvmModule))
    application {
        Window(
            onCloseRequest = ::exitApplication,
            title = "Site Info Detector",
        ) {
            val viewModel: RelayViewModel = koinInject()
            App(viewModel)
        }
    }
}
