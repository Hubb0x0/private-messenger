// Fixtures des règles .semgrep/android.yml (code volontairement interdit).
package fixtures

fun logging() {
    // ruleid: no-logging-android
    android.util.Log.d("tag", "message")
    // ruleid: no-logging-android
    println("x")
    // ok: no-logging-android
    val printer = "Log est un mot"
}

fun network() {
    // ruleid: no-network-outside-tor-android
    val c = java.net.URL("https://example.org").openConnection()
    // ruleid: no-network-outside-tor-android
    val client = okhttp3.OkHttpClient()
    // ok: no-network-outside-tor-android
    val relay = "abc.onion:5223"
}

fun identifiers(r: android.content.ContentResolver) {
    // ruleid: no-device-identifiers-android
    val id = android.provider.Settings.Secure.getString(r, android.provider.Settings.Secure.ANDROID_ID)
    // ruleid: no-device-identifiers-android
    val model = android.os.Build.MODEL
    // ok: no-device-identifiers-android
    val patch = android.os.Build.VERSION.SECURITY_PATCH
}

fun prefs(c: android.content.Context) {
    // ruleid: no-plaintext-preferences-android
    c.getSharedPreferences("p", 0)
    // ok: no-plaintext-preferences-android
    val backend = "setPreference"
}

fun services() {
    // ruleid: no-google-services-android
    val g = com.google.android.gms.common.GoogleApiAvailability.getInstance()
    // ruleid: no-google-services-android
    val f = "com.google.firebase:firebase-messaging:24.0.0"
    // ok: no-google-services-android
    val z = com.google.zxing.qrcode.QRCodeWriter()
}

fun images(data: ByteArray) {
    // ruleid: image-decoders-only-in-sandbox
    val b = android.graphics.BitmapFactory.decodeByteArray(data, 0, data.size)
    // ruleid: image-decoders-only-in-sandbox
    val p = android.media.MediaPlayer()
    // ok: image-decoders-only-in-sandbox
    val pixels = android.graphics.Bitmap.createBitmap(4, 4, android.graphics.Bitmap.Config.ARGB_8888)
}

fun qrCodes(frame: ByteArray) {
    // ruleid: qr-decoder-only-in-sandbox
    val r = com.google.zxing.qrcode.QRCodeReader()
    // ruleid: qr-decoder-only-in-sandbox
    val s = com.google.zxing.PlanarYUVLuminanceSource(frame, 4, 4, 0, 0, 4, 4, false)
    // ok: qr-decoder-only-in-sandbox
    val w = com.google.zxing.qrcode.QRCodeWriter()
}

fun calls() {
    // ruleid: no-call-libraries-android
    val pc = org.webrtc.PeerConnectionFactory.builder()
    // ruleid: no-call-libraries-android
    val t = android.telecom.TelecomManager.ACTION_CHANGE_DEFAULT_DIALER
    // ok: no-call-libraries-android
    val player = android.media.AudioTrack.MODE_STATIC
}

fun voice(data: ByteArray) {
    // ruleid: voice-decoder-only-in-sandbox
    val pcm = uniffi.pm_ffi.voiceDecode(data)
    // ok: voice-decoder-only-in-sandbox
    val info = uniffi.pm_ffi.voiceInspect(data)
    // ruleid: microphone-only-in-voice-recorder
    val source = android.media.MediaRecorder.AudioSource.MIC
    // ruleid: microphone-only-in-voice-recorder
    val permission = android.Manifest.permission.RECORD_AUDIO
}

fun links(text: String) {
    // ruleid: no-link-previews-or-remote-content-android
    val handler = androidx.compose.ui.platform.LocalUriHandler
    // ruleid: no-link-previews-or-remote-content-android
    android.text.util.Linkify.addLinks(null, 1)
    // ruleid: no-link-previews-or-remote-content-android
    coil.compose.AsyncImage(model = text, contentDescription = null)
    // ok: no-link-previews-or-remote-content-android
    androidx.compose.material3.Text(text)
}

fun radio(device: Any) {
    // ruleid: bluetooth-only-in-the-radio-process
    val m = android.bluetooth.BluetoothProfile.STATE_CONNECTED
    // ruleid: bluetooth-keeps-no-trace-and-gives-no-name
    device.createBond()
    // ruleid: bluetooth-keeps-no-trace-and-gives-no-name
    builder.setIncludeDeviceName(true)
    // ok: bluetooth-keeps-no-trace-and-gives-no-name
    builder.setIncludeDeviceName(false)
}
