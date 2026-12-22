// SPDX-License-Identifier: AGPL-3.0-only
// Voix anonymisée : parole → texte (whisper.cpp), puis texte → voix de synthèse (espeak-ng), la même pour
// tous. Rien n'est lu ni écrit sur le stockage, rien n'est journalisé.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pm {

constexpr int kRate = 16000;                       // mono, 16 bits, à l'entrée comme à la sortie
constexpr std::size_t kMaxSamples = 300u * kRate;  // cinq minutes, comme un message vocal
constexpr std::size_t kMaxText = 8000;             // octets UTF-8
constexpr int kWordsPerMinute = 150;

enum class Lang { kFrench, kEnglish };

// Transcrit `count` échantillons. Les échantillons, et leur copie, sont effacés dans tous les cas. Vrai si
// un texte non vide a été reconnu.
bool transcribe(const void* model, std::size_t model_len, std::int16_t* pcm, std::size_t count, Lang lang,
                std::string& text);

// Lit `text` avec la voix unique. Même texte, même langue : mêmes échantillons.
// Une seule lecture par processus : la seconde est refusée.
bool speak(const std::string& text, Lang lang, std::vector<std::int16_t>& pcm);

// Remplace ce qui n'est pas du texte ordinaire (caractères de contrôle, UTF-8 invalide) par des espaces.
std::string clean(const std::string& text);

void wipe(void* p, std::size_t n);

}  // namespace pm
