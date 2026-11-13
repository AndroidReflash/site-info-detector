package site.info.detector.composeScreens.relay

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeContentPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import site.info.detector.dataClasses.ModuleConfig
import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.RelayUiState
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.delay

@Composable
fun RelayScreen(
    state: RelayUiState,
    onModuleModeChange: (Int, ModuleMode) -> Unit,
    onModuleAddressChange: (Int, String) -> Unit,
    onModulePowerClick: (Int) -> Unit,
    onGenerateCerts: () -> Unit,
    onInstallCa: () -> Unit,
    onCheckCert: () -> Unit,
    onDismissCertDialog: () -> Unit,
    onExportCaCert: () -> Unit = {},
    onPollRelayEvent: () -> Unit = {},
) {
    LaunchedEffect(Unit) {
        while (true) {
            onPollRelayEvent()
            delay(1000)
        }
    }
    if (state.showCertDialog) {
        CertDialog(
            caReady = state.caReady,
            caInstalled = state.caInstalled,
            error = state.certError,
            canExportCaCert = state.canExportCaCert,
            onGenerate = onGenerateCerts,
            onInstall = onInstallCa,
            onCheck = onCheckCert,
            onDismiss = onDismissCertDialog,
        )
    }
    Column(
        modifier = Modifier
            .background(MaterialTheme.colorScheme.background)
            .safeContentPadding()
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (state.canExportCaCert) {
            var expanded by remember { mutableStateOf(false) }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement =
                    Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = state.deviceIp,
                    color = Color.White,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Box(
                    modifier = Modifier
                        .clickable { expanded = !expanded },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Filled.ArrowDropDown, "", tint = Color.White)
                }
            }
            if (expanded) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    ModeButton(
                        text = "Экспорт сертификата в Загрузки",
                        selected = true,
                        onClick = onExportCaCert,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        state.modules.forEachIndexed { index, module ->
            val externalInput =
                index > 0 &&
                    state.modules[index - 1].mode ==
                    ModuleMode.NETWORK
            val linkLive =
                module.isRunning &&
                    module.mode == ModuleMode.LOCAL &&
                    index < state.modules.lastIndex
            ModuleCard(
                module = module,
                port = state.modulePorts[module.name],
                externalInput = externalInput,
                maxConnections = when (module.name) {
                    "Capture" -> state.maxCaptureRelayConnections
                    "Collector" -> state.maxCollectorCaptureConnections
                    "Storage" -> state.maxStorageCollectorConnections
                    else -> 0
                },
                onModeChange = { onModuleModeChange(index, it) },
                onAddressChange = {
                    onModuleAddressChange(index, it)
                },
                onPowerClick = { onModulePowerClick(index) },
            )
            if (index < state.modules.lastIndex) {
                Text(
                    text = if (linkLive) "↓" else " ",
                    color = if (linkLive) {
                        Color.White
                    } else {
                        Color.Transparent
                    },
                    fontSize = 20.sp,
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

@Composable
private fun ModuleCard(
    module: ModuleConfig,
    port: Int?,
    externalInput: Boolean,
    maxConnections: Int,
    onModeChange: (ModuleMode) -> Unit,
    onAddressChange: (String) -> Unit,
    onPowerClick: () -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, Color.Gray)
            .padding(12.dp),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 5.dp),
                contentAlignment = Alignment.Center,
            ) {
                if (module.name != "Relay") {
                    val showStats = module.isRunning &&
                        module.mode == ModuleMode.LOCAL
                    WifiIcon(
                        modifier = Modifier.size(16.dp),
                        color = if (showStats && module.hasExternal) {
                            Color(0xFF1E88E5)
                        } else {
                            Color.Gray
                        },
                    )
                } else {
                    Box(modifier = Modifier.size(16.dp))
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = moduleLabel(module.name),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center,
                )

                if (module.name != "Relay") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement =
                            Arrangement.spacedBy(6.dp),
                    ) {
                        ModeButton(
                            text = "Локально",
                            selected = module.mode == ModuleMode.LOCAL,
                            onClick = { onModeChange(ModuleMode.LOCAL) },
                            modifier = Modifier.weight(1f),
                        )
                        ModeButton(
                            text = "По сети",
                            selected = module.mode == ModuleMode.NETWORK,
                            onClick = {
                                onModeChange(ModuleMode.NETWORK)
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement =
                            Arrangement.spacedBy(4.dp),
                        verticalAlignment =
                            Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = module.address,
                            onValueChange = onAddressChange,
                            modifier = Modifier.weight(1f),
                            placeholder = {
                                Text(
                                    text = "x.x.x.x",
                                    color = Color.Gray,
                                )
                            },
                            singleLine = true,
                            enabled =
                                module.mode == ModuleMode.NETWORK,
                        )
                        if (port != null) {
                            Text(
                                text = ":$port",
                                color = Color.White,
                            )
                        }
                    }
                }

                PowerButton(
                    isRunning = module.isRunning,
                    onClick = onPowerClick,
                )
                Text(
                    text = if (module.isRunning) {
                        "Активно"
                    } else {
                        "Неактивно"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White,
                )
                if (module.error.isNotBlank()) {
                    Text(
                        text = module.error,
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFF6B6B),
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 5.dp),
                contentAlignment = Alignment.Center,
            ) {
                if (module.name != "Relay") {
                    val showStats = module.mode == ModuleMode.LOCAL
                    if (showStats) {
                        val count = if (module.isRunning) {
                            module.connections
                        } else {
                            0
                        }
                        val c = if (count > 0) {
                            Color(0xFF388E3C)
                        } else {
                            Color.Gray
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            SignalIcon(
                                modifier = Modifier.size(14.dp),
                                color = c,
                            )
                            Text(
                                text = "$count/$maxConnections",
                                style = MaterialTheme.typography.bodySmall,
                                color = c,
                            )
                        }
                    } else {
                        Box(modifier = Modifier.size(14.dp))
                    }
                } else {
                    Box(modifier = Modifier.size(14.dp))
                }
            }
        }
    }
}

private fun moduleLabel(name: String): String = when (name) {
    "Relay" -> "передача трафика"
    "Capture" -> "расшифровка трафика"
    "Collector" -> "формирование данных"
    "Storage" -> "хранилище"
    else -> name
}

@Composable
private fun ModeButton(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .background(
                if (selected) {
                    Color(0xFF505050)
                } else {
                    Color.Transparent
                },
            )
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp, horizontal = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            color = Color.White,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun SignalIcon(modifier: Modifier = Modifier, color: Color) {
    Canvas(modifier = modifier) {
        val barW = size.width * 0.16f
        val gap = size.width * 0.08f
        val maxH = size.height
        val baseY = (size.height + maxH) / 2f
        val heights = listOf(0.25f, 0.45f, 0.7f, 1f)
        val totalW = 4 * barW + 3 * gap
        var x = (size.width - totalW) / 2f
        for (h in heights) {
            val bh = maxH * h
            drawRect(
                color = color,
                topLeft = Offset(x, baseY - bh),
                size = Size(barW, bh),
            )
            x += barW + gap
        }
    }
}

@Composable
private fun WifiIcon(modifier: Modifier = Modifier, color: Color) {
    Canvas(modifier = modifier) {
        val stroke = Stroke(
            width = (2f * size.minDimension / 16f)
                .coerceAtLeast(1f),
            cap = StrokeCap.Round,
        )
        val cx = size.width / 2f
        val cy = size.height * 0.75f
        for (k in listOf(0.32f, 0.6f, 0.88f)) {
            val r = size.minDimension * 0.5f * k
            drawArc(
                color = color,
                startAngle = -160f,
                sweepAngle = 140f,
                useCenter = false,
                topLeft = Offset(cx - r, cy - r),
                size = Size(r * 2f, r * 2f),
                style = stroke,
            )
        }
        drawCircle(
            color = color,
            radius = stroke.width * 0.8f,
            center = Offset(cx, cy),
        )
    }
}

@Composable
private fun PowerButton(isRunning: Boolean, onClick: () -> Unit) {
    val color = if (isRunning) {
        Color(0xFFD32F2F)
    } else {
        Color(0xFF388E3C)
    }
    Canvas(
        modifier = Modifier
            .size(72.dp)
            .clickable(onClick = onClick),
    ) {
        val strokeWidth = size.minDimension * 0.08f
        val radius = size.minDimension * 0.32f
        val center = Offset(
            size.width / 2f,
            size.height / 2f + size.height * 0.05f,
        )
        drawArc(
            color = color,
            startAngle = -60f,
            sweepAngle = 300f,
            useCenter = false,
            topLeft = Offset(
                center.x - radius,
                center.y - radius,
            ),
            size = Size(radius * 2f, radius * 2f),
            style = Stroke(
                width = strokeWidth,
                cap = StrokeCap.Round,
            ),
        )
        drawLine(
            color = color,
            start = Offset(
                size.width / 2f,
                center.y - radius - size.height * 0.08f,
            ),
            end = Offset(
                size.width / 2f,
                center.y - radius * 0.15f,
            ),
            strokeWidth = strokeWidth,
            cap = StrokeCap.Round,
        )
    }
}

@Composable
private fun CertDialog(
    caReady: Boolean,
    caInstalled: Boolean,
    error: String,
    canExportCaCert: Boolean,
    onGenerate: () -> Unit,
    onInstall: () -> Unit,
    onCheck: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Сертификат CA") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Для расшифровки HTTPS нужен корневой " +
                        "сертификат приложения. Его нужно " +
                        "сгенерировать во внутреннем " +
                        "хранилище и установить в системе " +
                        "вручную.",
                )
                Text(
                    if (caReady) {
                        "Файлы сертификата: есть"
                    } else {
                        "Файлы сертификата: нет"
                    },
                )
                Text(
                    if (caInstalled) {
                        "В системе: установлен"
                    } else {
                        "В системе: не установлен"
                    },
                )
                Text(
                    "После «Установить» Android откроет " +
                        "системный экран установки CA " +
                        "(корневого сертификата). Если " +
                        "блокировка экрана не настроена, " +
                        "Android сначала попросит её " +
                        "настроить. После установки " +
                        "нажмите «Проверить».",
                )
                if (canExportCaCert) {
                    Text(
                        "Если сертификат не удаётся " +
                            "установить через интерфейс " +
                            "приложения, экспортируйте его " +
                            "в Загрузки и установите вручную.",
                    )
                }
                if (error.isNotBlank()) {
                    Text(
                        error,
                        color = Color(0xFFFF6B6B),
                    )
                }
            }
        },
        confirmButton = {
            if (!caReady) {
                Button(onClick = onGenerate) { Text("Сгенерировать") }
            } else {
                Button(onClick = onInstall) { Text("Установить") }
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (caReady) {
                    TextButton(onClick = onCheck) {
                        Text("Проверить")
                    }
                }
                TextButton(onClick = onDismiss) { Text("Закрыть") }
            }
        },
    )
}
