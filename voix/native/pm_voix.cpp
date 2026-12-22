// SPDX-License-Identifier: AGPL-3.0-only
#include "pm_voix.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <memory>
#include <thread>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>
#include <whisper.h>

namespace pm {
namespace {

void silent(ggml_log_level, const char*, void*) {}

struct FreeContext {
    void operator()(whisper_context* c) const { whisper_free(c); }
};

// Efface un tampon quelle que soit l'issue.
template <typename T>
struct Wiped {
    T* data;
    std::size_t count;
    ~Wiped() { wipe(data, count * sizeof(T)); }
};

struct Output {
    std::vector<std::int16_t> samples;
    std::size_t limit = 0;
    bool full = false;
};

int on_samples(short* wav, int count, espeak_EVENT* events) {
    if (wav == nullptr || count <= 0 || events == nullptr) return 0;
    auto* out = static_cast<Output*>(events->user_data);
    if (out == nullptr) return 1;
    if (out->samples.size() + static_cast<std::size_t>(count) > out->limit) {
        out->full = true;
        return 1;  // arrêt : un texte trop long est refusé, jamais tronqué en silence
    }
    out->samples.insert(out->samples.end(), wav, wav + count);
    return 0;
}

// Ramène à kRate, par sinus cardinal fenêtré (espeak-ng produit du 22 050 Hz).
std::vector<std::int16_t> resample(const std::vector<std::int16_t>& in, int from) {
    constexpr int kHalf = 24;
    constexpr double kPi = 3.14159265358979323846;
    const double step = static_cast<double>(from) / kRate;
    const double cut = std::min(1.0, 1.0 / step) * 0.94;
    const auto n = static_cast<std::size_t>(static_cast<double>(in.size()) / step);
    std::vector<std::int16_t> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        const double x = static_cast<double>(i) * step;
        const auto mid = static_cast<long>(x);
        double sum = 0;
        for (long k = mid - kHalf + 1; k <= mid + kHalf; ++k) {
            if (k < 0 || k >= static_cast<long>(in.size())) continue;
            const double d = x - static_cast<double>(k);
            const double s = std::abs(d) < 1e-9 ? 1.0 : std::sin(kPi * d * cut) / (kPi * d * cut);
            const double w = 0.5 + 0.5 * std::cos(kPi * d / (kHalf + 1));
            sum += in[static_cast<std::size_t>(k)] * s * w * cut;
        }
        out[i] = static_cast<std::int16_t>(std::lround(std::clamp(sum, -32768.0, 32767.0)));
    }
    return out;
}

const char* voice_file(Lang lang) { return lang == Lang::kFrench ? "/pm/espeak-ng-data/lang/fr" : "/pm/espeak-ng-data/lang/en"; }

}  // namespace

void wipe(void* p, std::size_t n) {
    auto* b = static_cast<volatile unsigned char*>(p);
    while (n-- > 0) *b++ = 0;
}

std::string clean(const std::string& text) {
    std::string out;
    const auto at = [&](std::size_t i) { return static_cast<unsigned char>(text[i]); };
    for (std::size_t i = 0; i < text.size();) {
        const unsigned char c = at(i);
        const std::size_t len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        bool ok = len > 0 && i + len <= text.size() && !(len == 1 && (c < 0x20 || c == 0x7f)) && c != 0xc0 && c != 0xc1;
        for (std::size_t k = 1; ok && k < len; ++k) ok = (at(i + k) >> 6) == 2;
        if (ok && len == 3) ok = !(c == 0xe0 && at(i + 1) < 0xa0) && !(c == 0xed && at(i + 1) > 0x9f);
        if (ok && len == 4) ok = c <= 0xf4 && !(c == 0xf0 && at(i + 1) < 0x90) && !(c == 0xf4 && at(i + 1) > 0x8f);
        if (ok) {
            out.append(text, i, len);
            i += len;
        } else {
            out.push_back(' ');
            ++i;
        }
    }
    const auto first = out.find_first_not_of(' ');
    if (first == std::string::npos) return {};
    return out.substr(first, out.find_last_not_of(' ') - first + 1);
}

bool transcribe(const void* model, std::size_t model_len, std::int16_t* pcm, std::size_t count, Lang lang,
                std::string& text) {
    text.clear();
    if (pcm == nullptr) return false;
    const Wiped<std::int16_t> input{pcm, count};
    if (model == nullptr || count == 0 || count > kMaxSamples) return false;
    whisper_log_set(silent, nullptr);
    // Une seconde de silence au moins : whisper refuse les sons trop courts.
    std::vector<float> samples(std::max<std::size_t>(count, kRate) + kRate / 2, 0.0f);
    const Wiped<float> copy{samples.data(), samples.size()};
    std::transform(pcm, pcm + count, samples.begin(), [](std::int16_t s) { return static_cast<float>(s) / 32768.0f; });

    whisper_context_params cp = whisper_context_default_params();
    cp.use_gpu = false;
    // La bibliothèque ne modifie pas ce tampon (elle prend un pointeur non constant).
    const std::unique_ptr<whisper_context, FreeContext> ctx(
        whisper_init_from_buffer_with_params(const_cast<void*>(model), model_len, cp));
    if (!ctx) return false;
    whisper_full_params p = whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
    p.language = lang == Lang::kFrench ? "fr" : "en";  // jamais de détection automatique
    p.translate = false;
    p.no_context = true;
    p.no_timestamps = true;
    p.suppress_nst = true;
    p.print_progress = false;
    p.print_realtime = false;
    p.print_timestamps = false;
    p.print_special = false;
    p.n_threads = static_cast<int>(std::clamp(std::thread::hardware_concurrency(), 1u, 4u));
    if (whisper_full(ctx.get(), p, samples.data(), static_cast<int>(samples.size())) != 0) return false;
    std::string raw;
    for (int i = 0; i < whisper_full_n_segments(ctx.get()); ++i) {
        const char* s = whisper_full_get_segment_text(ctx.get(), i);
        if (s != nullptr) raw += s;
    }
    text = clean(raw);
    if (text.size() > kMaxText) text.clear();
    return !text.empty();
}

bool speak(const std::string& text, Lang lang, std::vector<std::int16_t>& pcm) {
    pcm.clear();
    const std::string words = clean(text);
    if (words.empty() || words.size() > kMaxText) return false;
    // espeak-ng garde un état d'une lecture à l'autre : le son dépendrait du texte précédent, donc du
    // téléphone. Une seule lecture par processus.
#ifndef PM_FUZZ
    static std::atomic_flag used = ATOMIC_FLAG_INIT;
    if (used.test_and_set()) return false;
#endif
    // Dossier fictif : les données sont dans la bibliothèque (pm_files.c).
    espeak_ng_InitializePath("/pm");
    espeak_ng_ERROR_CONTEXT error = nullptr;
    if (espeak_ng_Initialize(&error) != ENS_OK) {
        espeak_ng_ClearErrorContext(&error);
        return false;
    }
    espeak_ng_SetRandSeed(1);  // espeak-ng part sinon de l'heure du téléphone
    bool ok = espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, nullptr) == ENS_OK &&
              espeak_ng_SetVoiceByFile(voice_file(lang)) == ENS_OK &&
              espeak_ng_SetParameter(espeakRATE, kWordsPerMinute, 0) == ENS_OK;
    if (ok) {
        const int rate = espeak_ng_GetSampleRate();
        Output out;
        out.limit = static_cast<std::size_t>(rate) * (kMaxSamples / kRate);
        espeak_SetSynthCallback(on_samples);
        // Texte pur : ni SSML, ni phonèmes entre crochets.
        const auto got = espeak_ng_Synthesize(words.c_str(), words.size() + 1, 0, POS_CHARACTER, 0,
                                              espeakCHARS_UTF8, nullptr, &out);
        ok = got == ENS_OK && !out.full && !out.samples.empty();
        if (ok) pcm = resample(out.samples, rate);
    }
    espeak_ng_Terminate();
    return ok && !pcm.empty();
}

}  // namespace pm
