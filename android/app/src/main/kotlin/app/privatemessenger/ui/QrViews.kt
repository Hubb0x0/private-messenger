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
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.privatemessenger.Qr
import app.privatemessenger.QrScan
import app.privatemessenger.R
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
        // Toujours noir sur un cadre blanc, même en mode sombre : sinon les lecteurs ne le voient pas.
        modifier = modifier
            .widthIn(max = 320.dp)
            .fillMaxWidth()
            .aspectRatio(1f)
            .background(Color.White, RoundedCornerShape(12.dp))
            .padding(12.dp)
            .testTag("qr"),
        filterQuality = FilterQuality.None,
    )
}

/**
 * Lecteur de QR : caméra arrière (CameraX : aperçu et analyse seulement, aucune capture), décodage
 * dans le processus isolé des médias (`open` ouvre la séance, fermée avec la caméra) : le décodeur ne
 * tourne jamais dans le processus qui détient le coffre. Aucune image n'est enregistrée : chaque image est effacée après décodage
 * ([QrFrameHandler]). Seuls les QR de type `expected` sont retenus ; au premier, la caméra est coupée,
 * puis `onResult` est appelé une seule fois, sur le fil principal.
 */
@Composable
fun QrScanner(
    expected: app.privatemessenger.QrPolicy.Kind,
    open: () -> QrScan?,
    onResult: (ByteArray) -> Unit,
    modifier: Modifier = Modifier,
) {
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
        Column(modifier) { Text(stringResource(R.string.qr_camera_permission), Modifier.testTag("camera-permission")) }
        return
    }
    val owner = LocalLifecycleOwner.current
    val callback by rememberUpdatedState(onResult)
    val executor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context) }
    val opener by rememberUpdatedState(open)
    DisposableEffect(owner) {
        // Séance ouverte à la première image, sur le fil d'analyse (la liaison au service est bloquante).
        val session = AtomicReference<QrScan?>()
        val closed = AtomicBoolean(false)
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
                        val scan = session.get() ?: opener()?.also { opened ->
                            session.set(opened)
                            // La caméra a été fermée pendant l'ouverture : la séance l'est aussitôt.
                            if (closed.get()) session.getAndSet(null)?.close()
                        }
                        scan?.decode(frame, plane.rowStride, it.width, it.height)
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
            closed.set(true)
            session.getAndSet(null)?.close()
        }
    }
    AndroidView(factory = { previewView }, modifier = modifier.fillMaxWidth().aspectRatio(1f))
}

private const val BLACK = 0xFF000000.toInt()
private const val WHITE = 0xFFFFFFFF.toInt()
