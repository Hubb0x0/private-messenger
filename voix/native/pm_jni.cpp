// SPDX-License-Identifier: AGPL-3.0-only
// Deux fonctions, appelées par `app.privatemessenger.voix.NativeEngine`. Le texte passe en octets UTF-8
// (les chaînes JNI ont leur propre codage).
#include <jni.h>

#include "pm_voix.h"

namespace {
pm::Lang lang(jboolean french) { return french ? pm::Lang::kFrench : pm::Lang::kEnglish; }
}  // namespace

extern "C" JNIEXPORT jbyteArray JNICALL Java_app_privatemessenger_voix_NativeEngine_transcribe(
    JNIEnv* env, jclass, jobject model, jobject pcm, jint samples, jboolean french) {
    void* m = env->GetDirectBufferAddress(model);
    void* p = env->GetDirectBufferAddress(pcm);
    const jlong capacity = p == nullptr ? 0 : env->GetDirectBufferCapacity(pcm);
    if (m == nullptr || p == nullptr || samples <= 0 || static_cast<jlong>(samples) * 2 > capacity) return nullptr;
    try {
        std::string text;
        if (!pm::transcribe(m, static_cast<std::size_t>(env->GetDirectBufferCapacity(model)),
                            static_cast<std::int16_t*>(p), static_cast<std::size_t>(samples), lang(french), text)) {
            return nullptr;
        }
        const auto n = static_cast<jsize>(text.size());
        jbyteArray out = env->NewByteArray(n);
        if (out != nullptr) env->SetByteArrayRegion(out, 0, n, reinterpret_cast<const jbyte*>(text.data()));
        return out;
    } catch (...) {
        return nullptr;
    }
}

extern "C" JNIEXPORT jshortArray JNICALL Java_app_privatemessenger_voix_NativeEngine_speak(
    JNIEnv* env, jclass, jbyteArray text, jboolean french) {
    const jsize n = text == nullptr ? 0 : env->GetArrayLength(text);
    if (n <= 0 || static_cast<std::size_t>(n) > pm::kMaxText) return nullptr;
    try {
        std::string words(static_cast<std::size_t>(n), '\0');
        env->GetByteArrayRegion(text, 0, n, reinterpret_cast<jbyte*>(words.data()));
        std::vector<std::int16_t> pcm;
        if (!pm::speak(words, lang(french), pcm)) return nullptr;
        const auto count = static_cast<jsize>(pcm.size());
        jshortArray out = env->NewShortArray(count);
        if (out != nullptr) env->SetShortArrayRegion(out, 0, count, pcm.data());
        return out;
    } catch (...) {
        return nullptr;
    }
}
