package site.info.detector.di

import org.koin.android.ext.koin.androidContext
import org.koin.core.module.Module
import org.koin.dsl.module
import site.info.detector.DetectorApplication
import site.info.detector.platform.AndroidModuleController
import site.info.detector.platform.interfaces.BridgeProvider
import site.info.detector.platform.interfaces.ModuleController
import site.info.detector.platform.interfaces.RelayRuntime

val androidModule: Module = module {
    single<BridgeProvider> {
        (androidContext() as DetectorApplication).bridgeProvider
    }
    single<RelayRuntime> {
        (androidContext() as DetectorApplication).relayRuntime
    }
    single<ModuleController> {
        val app = androidContext() as DetectorApplication
        AndroidModuleController(
            app,
            app.filesDir.absolutePath,
            get(),
            get(),
        )
    }
}
