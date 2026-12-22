// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.MediaRecorder
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.io.ByteArrayOutputStream
import uniffi.pm_ffi.voiceInspect
import uniffi.pm_ffi.voiceMaxDurationMs
import uniffi.pm_ffi.voicePack
import uniffi.pm_ffi.voicePaddedDurationMs
import uniffi.pm_ffi.voiceSampleRate

/*
 * Messages vocaux (plan de travail, partie 3, point 2). Règle 11 : aucun appel, jamais — le microphone
 * n'est ouvert que pendant un enregistrement lancé par l'utilisateur et relâché dès qu'il s'arrête.
 *
 * - Enregistrement : son brut du microphone, complété par du silence jusqu'à un palier de durée, encodé
 *   en Opus par l'encodeur du téléphone, rangé dans le conteneur du projet (aucune métadonnée).
 * - Lecture : le message reçu — donc hostile — n'est décodé que par le décodeur Rust du cœur, dans le
 *   processus isolé du bac à sable ; le système ne reçoit que des échantillons bruts à jouer. Jamais
 *   le lecteur multimédia du système, jamais d'extracteur de conteneur.
 */

/** Conteneur et décodeur des messages vocaux (cœur Rust) ; remplacé dans les tests. */
interface VoiceCodec {
    /** Fréquence d'échantillonnage (mono, 16 bits), à l'enregistrement comme à la lecture. */
    val sampleRate: Int

    /** Durée maximale d'un enregistrement, en millisecondes. */
    val maxDurationMs: Int

    /** Durée arrondie au palier supérieur. */
    fun paddedDurationMs(audibleMs: Int): Int

    /** Range les paquets Opus dans le conteneur ; `null` s'ils sont refusés. */
    fun pack(packets: List<ByteArray>, audibleMs: Int): ByteArray?

    /** Durée à faire entendre d'un message reçu, en millisecondes ; `null` s'il est mal formé. */
    fun audibleMs(data: ByteArray): Int?

    /** Échantillons bruts (16 bits petit-boutistes) d'un message reçu ; `null` s'il est mal formé. */
    fun decode(data: ByteArray): ByteArray?
}

/**
 * Le cœur Rust : aucune de ces fonctions ne touche au coffre ni au réseau. Le conteneur est vérifié ici
 * (analyseur strict, sans décodage) ; le **décodage** du son, lui, n'a jamais lieu dans ce processus :
 * il est confié au bac à sable (processus isolé jetable), où tourne le décodeur Rust.
 */
class RustVoiceCodec(private val sandbox: MediaSandbox) : VoiceCodec {
    override val sampleRate: Int get() = voiceSampleRate().toInt()
    override val maxDurationMs: Int get() = voiceMaxDurationMs().toInt()

    override fun paddedDurationMs(audibleMs: Int): Int = voicePaddedDurationMs(audibleMs.toUInt()).toInt()

    override fun pack(packets: List<ByteArray>, audibleMs: Int): ByteArray? =
        runCatching { voicePack(packets, audibleMs.toUInt()) }.getOrNull()

    override fun audibleMs(data: ByteArray): Int? =
        runCatching { voiceInspect(data).audibleMs.toInt() }.getOrNull()

    override fun decode(data: ByteArray): ByteArray? = sandbox.decodeVoice(data)
}

/** Le microphone, réduit à ce qu'il faut pour un enregistrement ; remplacé dans les tests. */
interface Microphone {
    /** Ouvre le microphone ; faux s'il est indisponible ou si la permission manque. */
    fun open(sampleRate: Int): Boolean

    /** Lit des échantillons (16 bits) ; nombre d'octets lus, négatif ou nul si la lecture est finie. */
    fun read(buffer: ByteArray): Int

    /** Relâche le microphone (sans effet s'il n'est pas ouvert). */
    fun release()
}

/** Encodeur Opus : son brut mono 16 bits → un paquet Opus par trame de 20 ms ; `null` en cas d'échec. */
fun interface OpusEncoder {
    fun encode(pcm: ByteArray, sampleRate: Int): List<ByteArray>?
}

/** Enregistrement d'un message vocal ; remplacé dans les tests. */
interface VoiceRecorder {
    /** Faux si ce téléphone ne sait pas enregistrer (pas d'encodeur Opus : Android 9). */
    val available: Boolean

    /** Ouvre le microphone et commence à enregistrer, au plus `maxMs` ; faux si c'est impossible. */
    fun start(maxMs: Int): Boolean

    /** Arrête d'enregistrer et **relâche le microphone tout de suite** (appel court). */
    fun halt()

    /** Après [halt] : encode et rend le message prêt à envoyer ; `null` s'il est trop court ou raté. */
    fun finish(): ByteArray?

    /**
     * Après [halt] : le son brut (voix anonymisée), oublié par l'enregistreur ; `null` s'il est trop court.
     * L'appelant l'efface.
     */
    fun raw(): ByteArray?

    /** Encode un son brut et rend le message prêt à envoyer ; `pcm` est effacé dans tous les cas. */
    fun encode(pcm: ByteArray): ByteArray?

    /** Arrête, relâche le microphone et oublie le son enregistré. */
    fun cancel()
}

/** Lecture d'échantillons bruts ; remplacé dans les tests. */
interface VoicePlayer {
    /** Joue `pcm` (mono, 16 bits) ; `onDone` est appelé sur le fil principal à la fin. */
    fun play(pcm: ByteArray, sampleRate: Int, onDone: () -> Unit)

    /** Arrête la lecture en cours. */
    fun stop()
}

/**
 * Tout ce qu'il faut au modèle pour les messages vocaux. `giveBack` est appelé à la fin de chaque
 * enregistrement, quelle qu'en soit l'issue : la permission du microphone est rendue au système.
 */
class VoiceKit(
    val codec: VoiceCodec,
    val recorder: VoiceRecorder,
    val player: VoicePlayer,
    val giveBack: () -> Unit = {},
    val mask: VoiceMask? = null,
)

/**
 * Enregistreur : lit le microphone sur un fil à part, borne la durée, relâche le microphone dès l'arrêt
 * (ou dès la durée maximale atteinte), puis complète par du silence jusqu'au palier et encode.
 */
class VoiceCapture(
    private val codec: VoiceCodec,
    private val microphone: Microphone,
    private val encoder: OpusEncoder,
    override val available: Boolean = true,
) : VoiceRecorder {
    private val lock = Any()
    private var reader: Thread? = null
    private var captured: ByteArrayOutputStream? = null

    @Volatile
    private var running = false

    override fun start(maxMs: Int): Boolean = synchronized(lock) {
        if (!available || reader != null) return false
        captured?.let(::wipe)
        captured = null
        val rate = codec.sampleRate
        val opened = runCatching { microphone.open(rate) }.getOrDefault(false)
        if (!opened) {
            runCatching { microphone.release() }
            return false
        }
        val out = ByteArrayOutputStream()
        val limit = bytesFor(minOf(maxMs, codec.maxDurationMs), rate)
        running = true
        captured = out
        reader = Thread {
            val buffer = ByteArray(READ_BYTES)
            try {
                while (running && out.size() < limit) {
                    val n = microphone.read(buffer)
                    if (n <= 0) break
                    synchronized(out) { out.write(buffer, 0, minOf(n, limit - out.size())) }
                }
            } catch (_: Exception) {
                // Microphone retiré ou repris par le système : l'enregistrement s'arrête là.
            } finally {
                // Durée maximale atteinte ou arrêt demandé : le microphone est rendu aussitôt.
                runCatching { microphone.release() }
                buffer.fill(0)
            }
        }.apply {
            isDaemon = true
            start()
        }
        true
    }

    override fun halt() {
        val thread = synchronized(lock) {
            running = false
            reader.also { reader = null }
        } ?: return
        // Relâché même si le fil de lecture est bloqué dans une lecture : c'est ce qui la débloque.
        runCatching { microphone.release() }
        runCatching { thread.join(JOIN_MS) }
    }

    override fun finish(): ByteArray? = raw()?.let(::encode)

    override fun raw(): ByteArray? {
        halt()
        val out = synchronized(lock) { captured.also { captured = null } } ?: return null
        val rate = codec.sampleRate
        val recorded = synchronized(out) { out.toByteArray() }
        wipe(out)
        if (durationMs(recorded, rate) < MIN_MS) {
            recorded.fill(0)
            return null
        }
        return recorded
    }

    override fun encode(pcm: ByteArray): ByteArray? {
        val rate = codec.sampleRate
        val audibleMs = durationMs(pcm, rate)
        if (audibleMs > codec.maxDurationMs) {
            pcm.fill(0)
            return null
        }
        // Silence jusqu'au palier : la taille du message ne donne pas sa durée exacte.
        val padded = pcm.copyOf(bytesFor(codec.paddedDurationMs(audibleMs), rate))
        pcm.fill(0)
        try {
            val packets = runCatching { encoder.encode(padded, rate) }.getOrNull() ?: return null
            return codec.pack(packets, audibleMs)
        } finally {
            padded.fill(0)
        }
    }

    override fun cancel() {
        halt()
        synchronized(lock) { captured.also { captured = null } }?.let(::wipe)
    }

    private fun wipe(out: ByteArrayOutputStream) = synchronized(out) {
        val size = out.size()
        out.reset()
        out.write(ByteArray(size), 0, size)
        out.reset()
    }

    companion object {
        /** En dessous, l'enregistrement est tenu pour un appui par erreur. */
        const val MIN_MS = 500
        const val BYTES_PER_SAMPLE = 2
        private const val READ_BYTES = 3200
        private const val JOIN_MS = 2_000L

        private fun durationMs(pcm: ByteArray, sampleRate: Int): Int =
            (pcm.size.toLong() / BYTES_PER_SAMPLE * 1000 / sampleRate).toInt()

        /** Octets de son brut pour `ms` millisecondes (mono, 16 bits). */
        fun bytesFor(ms: Int, sampleRate: Int): Int = ms / 20 * (sampleRate / 50) * BYTES_PER_SAMPLE
    }
}

/** Permission du microphone : demandée au moment d'enregistrer, jamais avant. */
object MicrophonePermission {
    const val NAME = Manifest.permission.RECORD_AUDIO

    fun granted(context: Context): Boolean =
        context.checkSelfPermission(NAME) == PackageManager.PERMISSION_GRANTED

    /**
     * Android 13 et plus : la permission est rendue dès que l'application est fermée (elle sera
     * redemandée au prochain enregistrement). Avant Android 13, seul l'utilisateur peut la retirer.
     */
    fun giveBack(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching { context.revokeSelfPermissionOnKill(NAME) }
        }
    }
}

/** Le vrai microphone : source « MIC », jamais un mode d'appel. */
class AndroidMicrophone : Microphone {
    private var record: AudioRecord? = null

    @Synchronized
    @android.annotation.SuppressLint("MissingPermission") // vérifiée par l'écran avant `start`
    override fun open(sampleRate: Int): Boolean {
        release()
        val min = AudioRecord.getMinBufferSize(
            sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT,
        )
        if (min <= 0) return false
        val created = AudioRecord(
            MediaRecorder.AudioSource.MIC,
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
            maxOf(min, sampleRate),
        )
        if (created.state != AudioRecord.STATE_INITIALIZED) {
            created.release()
            return false
        }
        created.startRecording()
        if (created.recordingState != AudioRecord.RECORDSTATE_RECORDING) {
            created.release()
            return false
        }
        record = created
        return true
    }

    override fun read(buffer: ByteArray): Int {
        val current = synchronized(this) { record } ?: return -1
        return current.read(buffer, 0, buffer.size)
    }

    @Synchronized
    override fun release() {
        val current = record ?: return
        record = null
        runCatching { current.stop() }
        current.release()
    }
}

/**
 * Encodeur Opus du téléphone (obligatoire à partir d'Android 10). Il ne reçoit que notre propre
 * enregistrement ; une trame de 20 ms par tampon d'entrée, donc un paquet Opus par tampon de sortie.
 */
class AndroidOpusEncoder : OpusEncoder {
    override fun encode(pcm: ByteArray, sampleRate: Int): List<ByteArray>? {
        val frame = sampleRate / 50 * VoiceCapture.BYTES_PER_SAMPLE
        if (pcm.isEmpty() || pcm.size % frame != 0) return null
        val codec = runCatching { MediaCodec.createEncoderByType(MIME) }.getOrNull() ?: return null
        try {
            val format = MediaFormat.createAudioFormat(MIME, sampleRate, 1).apply {
                setInteger(MediaFormat.KEY_BIT_RATE, BIT_RATE)
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, frame)
            }
            codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            codec.start()
            val packets = ArrayList<ByteArray>(pcm.size / frame)
            val info = MediaCodec.BufferInfo()
            var offset = 0
            var inputDone = false
            var idle = 0
            while (idle < MAX_IDLE) {
                var progressed = false
                if (!inputDone) {
                    val index = codec.dequeueInputBuffer(TIMEOUT_US)
                    if (index >= 0) {
                        progressed = true
                        if (offset < pcm.size) {
                            val buffer = codec.getInputBuffer(index) ?: return null
                            buffer.clear()
                            buffer.put(pcm, offset, frame)
                            val micros = offset.toLong() / frame * FRAME_US
                            codec.queueInputBuffer(index, 0, frame, micros, 0)
                            offset += frame
                        } else {
                            codec.queueInputBuffer(index, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                            inputDone = true
                        }
                    }
                }
                val out = codec.dequeueOutputBuffer(info, TIMEOUT_US)
                if (out >= 0) {
                    progressed = true
                    val config = info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0
                    if (!config && info.size > 0) {
                        val buffer = codec.getOutputBuffer(out) ?: return null
                        val packet = ByteArray(info.size)
                        buffer.position(info.offset)
                        buffer.get(packet)
                        packets += packet
                    }
                    codec.releaseOutputBuffer(out, false)
                    if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) return packets
                }
                idle = if (progressed) 0 else idle + 1
            }
            return null
        } catch (_: Exception) {
            return null
        } finally {
            runCatching { codec.stop() }
            codec.release()
        }
    }

    companion object {
        private const val MIME = MediaFormat.MIMETYPE_AUDIO_OPUS
        private const val BIT_RATE = 16_000
        private const val FRAME_US = 20_000L
        private const val TIMEOUT_US = 10_000L
        private const val MAX_IDLE = 500

        /** Un encodeur Opus existe sur ce téléphone. */
        fun exists(): Boolean = runCatching {
            MediaCodec.createEncoderByType(MIME).release()
            true
        }.getOrDefault(false)
    }
}

/** Lecture par `AudioTrack` : le système ne reçoit que des échantillons bruts déjà décodés. */
class AndroidVoicePlayer : VoicePlayer {
    private val main = Handler(Looper.getMainLooper())
    private var track: AudioTrack? = null

    @Synchronized
    override fun play(pcm: ByteArray, sampleRate: Int, onDone: () -> Unit) {
        stop()
        val frames = pcm.size / VoiceCapture.BYTES_PER_SAMPLE
        if (frames == 0) {
            main.post(onDone)
            return
        }
        val created = runCatching {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                )
                .setTransferMode(AudioTrack.MODE_STATIC)
                .setBufferSizeInBytes(frames * VoiceCapture.BYTES_PER_SAMPLE)
                .build()
        }.getOrNull()
        if (created == null || created.state == AudioTrack.STATE_UNINITIALIZED) {
            created?.release()
            main.post(onDone)
            return
        }
        created.write(pcm, 0, frames * VoiceCapture.BYTES_PER_SAMPLE)
        created.notificationMarkerPosition = frames
        created.setPlaybackPositionUpdateListener(
            object : AudioTrack.OnPlaybackPositionUpdateListener {
                override fun onMarkerReached(reached: AudioTrack?) {
                    synchronized(this@AndroidVoicePlayer) {
                        if (track !== created) return
                        stop()
                    }
                    onDone()
                }

                override fun onPeriodicNotification(reached: AudioTrack?) = Unit
            },
            main,
        )
        track = created
        created.play()
    }

    @Synchronized
    override fun stop() {
        val current = track ?: return
        track = null
        runCatching { current.pause() }
        runCatching { current.flush() }
        current.release()
    }
}
