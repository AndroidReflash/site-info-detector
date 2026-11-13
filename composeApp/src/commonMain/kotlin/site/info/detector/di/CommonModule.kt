package site.info.detector.di

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.koin.core.module.Module
import org.koin.core.module.dsl.singleOf
import org.koin.core.module.dsl.viewModelOf
import org.koin.dsl.bind
import org.koin.dsl.module
import site.info.detector.repositories.RelayRepositoryImpl
import site.info.detector.repositories.interfaces.RelayRepository
import site.info.detector.viewModels.RelayViewModel

val commonModule: Module = module {
    single { CoroutineScope(SupervisorJob() + Dispatchers.Default) }
    singleOf(::RelayRepositoryImpl) bind RelayRepository::class
    viewModelOf(::RelayViewModel)
}
