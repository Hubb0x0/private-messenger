// SPDX-License-Identifier: AGPL-3.0-only
// Fuzzing de la lecture de texte (espeak-ng, `clean`) sous ASan et UBSan. Jamais dans l'APK.
#include <cstdlib>

#include "pm_voix.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) return 0;
    const std::string text(reinterpret_cast<const char*>(data) + 1, size - 1);
    const std::string once = pm::clean(text);
    if (pm::clean(once) != once) std::abort();
    std::vector<std::int16_t> pcm;
    pm::speak(text, (data[0] & 1) != 0 ? pm::Lang::kFrench : pm::Lang::kEnglish, pcm);
    if (pcm.size() > pm::kMaxSamples) std::abort();
    return 0;
}
