package site.info.detector

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import org.koin.android.ext.android.inject
import site.info.detector.viewModels.RelayViewModel

class MainActivity : ComponentActivity() {
    private var pendingCaptureAddr: String? = null

    private fun localCaptureAddr(): String =
        (application as DetectorApplication).localCaptureAddr()

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
                val addr = pendingCaptureAddr ?: localCaptureAddr()
        pendingCaptureAddr = null
        if (result.resultCode == Activity.RESULT_OK) {
            val intent = Intent(
                this,
                RelayForegroundService::class.java,
            ).apply {
                action = RelayForegroundService.ACTION_START
                putExtra(
                    RelayForegroundService.EXTRA_CAPTURE_ADDR,
                    addr,
                )
            }
            startForegroundService(intent)
        }
    }

    private val storagePermissionLauncher =
        registerForActivityResult(
            ActivityResultContracts.RequestPermission(),
        ) { granted ->
            if (granted) {
                viewModel.onExportCaCert()
            } else {
                Toast.makeText(
                    this,
                    "Дайте разрешение на запись в Загрузки",
                    Toast.LENGTH_LONG,
                ).show()
            }
        }

    private fun exportCaCertWithPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            viewModel.onExportCaCert()
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.WRITE_EXTERNAL_STORAGE,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            viewModel.onExportCaCert()
        } else {
            storagePermissionLauncher.launch(
                Manifest.permission.WRITE_EXTERNAL_STORAGE,
            )
        }
    }

    private val viewModel: RelayViewModel by inject()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        handleVpnPrepareIntent(intent)

        setContent {
            App(
                viewModel = viewModel,
                onExportCaCert = ::exportCaCertWithPermission,
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleVpnPrepareIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshCertState()
    }

    private fun handleVpnPrepareIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("vpn_prepare", false) == true) {
            pendingCaptureAddr = intent.getStringExtra(
                RelayForegroundService.EXTRA_CAPTURE_ADDR,
            ) ?: localCaptureAddr()
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                vpnPrepareLauncher.launch(prepare)
            } else {
        val addr = pendingCaptureAddr ?: localCaptureAddr()
                pendingCaptureAddr = null
                val svc = Intent(
                    this,
                    RelayForegroundService::class.java,
                ).apply {
                    action = RelayForegroundService.ACTION_START
                    putExtra(
                        RelayForegroundService.EXTRA_CAPTURE_ADDR,
                        addr,
                    )
                }
                startForegroundService(svc)
            }
        }
    }
}
