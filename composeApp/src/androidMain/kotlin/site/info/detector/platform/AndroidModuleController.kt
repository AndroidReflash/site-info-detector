package site.info.detector.platform

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.security.KeyChain
import android.widget.Toast
import site.info.detector.dataClasses.ModuleMode
import site.info.detector.dataClasses.ModuleOpResult
import site.info.detector.dataClasses.ModuleStats
import site.info.detector.platform.interfaces.BridgeProvider
import site.info.detector.platform.interfaces.ModuleController
import site.info.detector.platform.interfaces.RelayRuntime
import uniffi.android_bridge.SocketProtector
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class AndroidModuleController(
    private val appContext: Context,
    private val filesDirPath: String,
    private val bridgeProvider: BridgeProvider,
    private val relayRuntime: RelayRuntime,
) : ModuleController {
    private val bridge get() = bridgeProvider.bridge

    override fun toggleRelay(
        running: Boolean,
        captureMode: ModuleMode,
        captureAddress: String,
    ): ModuleOpResult {
        return if (running) {
            relayRuntime.stop()
            ModuleOpResult(true)
        } else {
            val ports = bridge.modulePorts()
            val addr = when (captureMode) {
                ModuleMode.LOCAL ->
                    "${bridge.loopbackIpv4()}:${ports.capture}"
                ModuleMode.NETWORK -> {
                    val host = captureAddress.trim()
                    if (host.isEmpty()) {
                        return ModuleOpResult(
                            false,
                            "адрес Capture пуст",
                        )
                    }
                    "$host:${ports.capture}"
                }
            }
            relayRuntime.start(addr)
        }
    }

    override fun toggleCapture(
        running: Boolean,
        collectorMode: ModuleMode,
        collectorAddress: String,
    ): ModuleOpResult {
        return if (running) {
            bridge.stopCapture(); ModuleOpResult(true)
        } else {
            val ports = bridge.modulePorts()
            val collector = when (collectorMode) {
                ModuleMode.LOCAL ->
                    "${bridge.loopbackIpv4()}:${ports.collector}"
                ModuleMode.NETWORK -> {
                    val host = collectorAddress.trim()
                    if (host.isEmpty()) {
                        return ModuleOpResult(
                            false,
                            "адрес Collector пуст",
                        )
                    }
                    "$host:${ports.collector}"
                }
            }
            val res = bridge.startCapture(
                "${bridge.unspecifiedIpv4()}:${ports.capture}",
                collector,
                filesDirPath,
            )
            ModuleOpResult(res.ok, res.error)
        }
    }

    override fun toggleCollector(
        running: Boolean,
        storageMode: ModuleMode,
        storageAddress: String,
    ): ModuleOpResult {
        return if (running) {
            bridge.stopCollector(); ModuleOpResult(true)
        } else {
            val ports = bridge.modulePorts()
            val storage = when (storageMode) {
                ModuleMode.LOCAL ->
                    "${bridge.loopbackIpv4()}:${ports.storage}"
                ModuleMode.NETWORK -> {
                    val host = storageAddress.trim()
                    if (host.isEmpty()) {
                        return ModuleOpResult(
                            false,
                            "адрес Storage пуст",
                        )
                    }
                    "$host:${ports.storage}"
                }
            }
            val res = bridge.startCollector(
                "${bridge.unspecifiedIpv4()}:${ports.collector}",
                storage,
                filesDirPath,
            )
            ModuleOpResult(res.ok, res.error)
        }
    }

    override fun toggleStorage(running: Boolean): ModuleOpResult {
        return if (running) {
            bridge.stopStorage(); ModuleOpResult(true)
        } else {
            val ports = bridge.modulePorts()
            val protector = object : SocketProtector {
                override fun protect(fd: Int): Boolean = true
            }
            val sd = bridge.storageDefaults()
            val unspecified = bridge.unspecifiedIpv4()
            val res = bridge.startStorageWithProtect(
                "$unspecified:${ports.storage}",
                "$unspecified:${ports.storageHttp}",
                "$filesDirPath/${sd.dbPath}",
                "$filesDirPath/${sd.blobDir}",
                filesDirPath,
                protector,
            )
            ModuleOpResult(res.ok, res.error)
        }
    }

    override fun ensureCerts(): ModuleOpResult {
        val res = bridge.ensureCerts(filesDirPath)
        return ModuleOpResult(res.ok, res.error)
    }

    override fun hasCaCert(): Boolean =
        File(
            filesDirPath,
            "${bridge.certFiles().certDir}/${bridge.certFiles().caCert}",
        ).exists()

    override fun isCaInstalled(): Boolean {
        val certFile = File(
            filesDirPath,
            "${bridge.certFiles().certDir}/${bridge.certFiles().caCert}",
        )
        if (!certFile.exists()) return false
        val ca = loadCa(certFile) ?: return false
        return try {
            val ks = java.security.KeyStore.getInstance(
                "AndroidCAStore",
            )
            ks.load(null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val installed =
                    ks.getCertificate(alias) as? X509Certificate
                        ?: continue
                val sameSubject =
                    installed.subjectX500Principal ==
                        ca.subjectX500Principal
                val sameKey = installed.publicKey.encoded
                    .contentEquals(ca.publicKey.encoded)
                if (sameSubject && sameKey) {
                    return true
                }
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    override fun takeRelayEvent(): String =
        bridge.takeRelayEvent()

    override fun getModuleStats(name: String): ModuleStats {
        val s = bridge.getModuleStats(name)
        return ModuleStats(
            connections = s.connections.toInt(),
            external = s.external,
        )
    }

    override fun maxCaptureRelayConnections(): Int =
        bridge.maxCaptureRelayConnections().toInt()

    override fun maxCollectorCaptureConnections(): Int =
        bridge.maxCollectorCaptureConnections().toInt()

    override fun maxStorageCollectorConnections(): Int =
        bridge.maxStorageCollectorConnections().toInt()

    override fun modulePorts(): Map<String, Int> {
        val ports = bridge.modulePorts()
        return mapOf(
            "Capture" to ports.capture.toInt(),
            "Collector" to ports.collector.toInt(),
            "Storage" to ports.storage.toInt(),
        )
    }

    override fun certFiles(): Map<String, String> {
        val cf = bridge.certFiles()
        return mapOf(
            "certDir" to cf.certDir,
            "caCert" to cf.caCert,
            "captureCert" to cf.captureCert,
            "captureKey" to cf.captureKey,
        )
    }

    override fun canExportCaCert(): Boolean = true

    override fun deviceIp(): String = bridge.deviceIp()

    override fun exportCaCert(): ModuleOpResult {
        val cf = bridge.certFiles()
        val src = File(
            File(filesDirPath, cf.certDir),
            cf.caCert,
        )
        val res = if (!src.exists()) {
            ModuleOpResult(
                false,
                "Сначала сгенерируйте сертификат",
            )
        } else {
            try {
                if (Build.VERSION.SDK_INT >=
                    Build.VERSION_CODES.Q
                ) {
                    exportCaCertMediaStore(src, cf.caCert)
                } else {
                    exportCaCertLegacy(src, cf.caCert)
                }
            } catch (e: Exception) {
                ModuleOpResult(
                    false,
                    e.message ?: "ошибка экспорта",
                )
            }
        }
        Handler(Looper.getMainLooper()).post {
            Toast.makeText(
                appContext,
                res.error,
                Toast.LENGTH_LONG,
            ).show()
        }
        return res
    }

    private fun exportCaCertLegacy(
        src: File,
        name: String,
    ): ModuleOpResult {
        val downloads =
            Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS,
            )
        downloads.mkdirs()
        val dst = File(downloads, name)
        src.inputStream().use { input ->
            dst.outputStream().use { output ->
                input.copyTo(output)
            }
        }
        return ModuleOpResult(
            true,
            "Сертификат перемещён в Загрузки: файл $name",
        )
    }

    private fun exportCaCertMediaStore(
        src: File,
        name: String,
    ): ModuleOpResult {
        val resolver = appContext.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(
                MediaStore.Downloads.MIME_TYPE,
                "application/x-x509-ca-cert",
            )
            put(
                MediaStore.Downloads.RELATIVE_PATH,
                Environment.DIRECTORY_DOWNLOADS,
            )
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            values,
        ) ?: return ModuleOpResult(
            false,
            "не удалось создать файл в Загрузках",
        )
        resolver.openOutputStream(uri)?.use { out ->
            src.inputStream().use { it.copyTo(out) }
        } ?: return ModuleOpResult(
            false,
            "не удалось записать файл",
        )
        values.clear()
        values.put(MediaStore.Downloads.IS_PENDING, 0)
        resolver.update(uri, values, null, null)
        return ModuleOpResult(
            true,
            "Сертификат перемещён в Загрузки: файл $name",
        )
    }

    override fun installCa() {
        val certFile = File(
            filesDirPath,
            "${bridge.certFiles().certDir}/${bridge.certFiles().caCert}",
        )
        val ca = loadCa(certFile) ?: return
        val intent = KeyChain.createInstallIntent().apply {
            putExtra(KeyChain.EXTRA_CERTIFICATE, ca.encoded)
            putExtra(KeyChain.EXTRA_NAME, "Site Moves Detector CA")
            addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        appContext.startActivity(intent)
    }

    private fun loadCa(file: File): X509Certificate? {
        if (!file.exists()) return null
        return try {
            file.inputStream().use { input ->
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(input)
                    as? X509Certificate
            }
        } catch (_: Exception) {
            null
        }
    }
}
