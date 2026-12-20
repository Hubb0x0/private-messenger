// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.privatemessenger.Qr
import app.privatemessenger.R
import com.google.zxing.PlanarYUVLuminanceSource
import java.util.concurrent.Executors

/** Image du QR de `bytes`. */
@Composable
fun QrImage(bytes: ByteArray, modifier: Modifier = Modifier) {
    val bitmap = remember(bytes.contentHashCode()) {
        val matrix = Qr.encode(bytes)
        val pixels = IntArray(matrix.width * matrix.height) { i ->
            if (matrix.get(i % matrix.width, i / matrix.width)) BLACK else WHITE
        }
        Bitmap.createBitmap(pixels, matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
    }
    Image(
        bitmap = bitmap.asImageBitmap(),
        contentDescription = stringResource(R.string.qr_description),
        modifier = modifier.fillMaxWidth().aspectRatio(1f).testTag("qr"),
    )
}

/**
 * Lecteur de QR : caméra arrière (CameraX : aperçu et analyse seulement, aucune capture), décodage
 * local (zxing). Aucune image n'est enregistrée : chaque image est effacée après décodage
 * ([QrFrameHandler]). Seuls les QR de type `expected` sont retenus ; au premier, la caméra est coupée,
 * puis `onResult` est appelé une seule fois, sur le fil principal.
 */
@Composable
fun QrScanner(expected: app.privatemessenger.QrPolicy.Kind, onResult: (ByteArray) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
    }
    LaunchedEffect(Unit) { if (!granted) launcher.launch(Manifest.permission.CAMERA) }
    if (!granted) {
        Column(modifier) { Text(stringResource(R.string.qr_camera_permission)) }
        return
    }
    val owner = LocalLifecycleOwner.current
    val callback by rememberUpdatedState(onResult)
    val executor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context) }
    DisposableEffect(owner) {
        val future = ProcessCameraProvider.getInstance(context)
        val main = ContextCompat.getMainExecutor(context)
        val handler = app.privatemessenger.QrFrameHandler(
            expected,
            stopCamera = { main.execute { if (future.isDone) future.get().unbindAll() } },
            deliver = { bytes -> main.execute { callback(bytes) } },
        )
        future.addListener({
            val provider = future.get()
            val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(executor) { image ->
                image.use {
                    val plane = it.planes[0]
                    val buffer = plane.buffer
                    val data = ByteArray(buffer.remaining()).also { d -> buffer.get(d) }
                    handler.onFrame(data) { frame ->
                        Qr.decode(PlanarYUVLuminanceSource(frame, plane.rowStride, it.height, 0, 0, it.width, it.height, false))
                    }
                }
            }
            provider.unbindAll()
            if (handler.finished) return@addListener
            provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            if (future.isDone) future.get().unbindAll()
            executor.shutdown()
        }
    }
    AndroidView(factory = { previewView }, modifier = modifier.fillMaxWidth().aspectRatio(1f))
}

private const val BLACK = 0xFF000000.toInt()
private const val WHITE = 0xFFFFFFFF.toInt()
