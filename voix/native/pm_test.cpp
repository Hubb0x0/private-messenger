// SPDX-License-Identifier: AGPL-3.0-only
// Programme de test (ordinateur) : jamais dans l'APK.
//   transcribe MODELE LANGUE < pcm   → texte
//   speak LANGUE < texte > pcm
//   convert MODELE LANGUE < pcm > pcm : la chaîne complète
//   self : vérifications sans modèle
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>

#include <sys/wait.h>
#include <unistd.h>

#include "pm_voix.h"

namespace {
int fails = 0;
void check(bool ok, const char* what) {
    std::fprintf(stderr, "%s %s\n", ok ? "ok   " : "ECHEC", what);
    if (!ok) ++fails;
}
std::string input() { return {std::istreambuf_iterator<char>(std::cin), {}}; }
pm::Lang lang(const char* s) { return std::strcmp(s, "en") == 0 ? pm::Lang::kEnglish : pm::Lang::kFrench; }

// Chaque lecture dans un processus neuf, comme sur le téléphone.
bool fresh_speak(const std::string& text, pm::Lang l, std::vector<std::int16_t>& pcm) {
    pcm.clear();
    int fds[2];
    if (pipe(fds) != 0) return false;
    const pid_t child = fork();
    if (child == 0) {
        std::vector<std::int16_t> out;
        const bool ok = pm::speak(text, l, out);
        const char* p = reinterpret_cast<const char*>(out.data());
        for (std::size_t left = out.size() * 2; left > 0;) {
            const ssize_t n = write(fds[1], p, left);
            if (n <= 0) _exit(1);
            p += n;
            left -= static_cast<std::size_t>(n);
        }
        _exit(ok ? 0 : 1);
    }
    close(fds[1]);
    std::string raw;
    char buffer[65536];
    for (ssize_t n; (n = read(fds[0], buffer, sizeof buffer)) > 0;) raw.append(buffer, static_cast<std::size_t>(n));
    close(fds[0]);
    int status = 1;
    waitpid(child, &status, 0);
    pcm.resize(raw.size() / 2);
    std::memcpy(pcm.data(), raw.data(), pcm.size() * 2);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int self() {
    using pm::Lang;
    std::vector<std::int16_t> a, b, c;
    check(fresh_speak("Bonjour, à demain.", Lang::kFrench, a) && a.size() > pm::kRate / 2, "le français est lu");
    check(fresh_speak("Bonjour, à demain.", Lang::kFrench, b) && a == b, "même texte, même son");
    check(fresh_speak("Hello, see you tomorrow.", Lang::kEnglish, c) && c.size() > pm::kRate / 2, "l'anglais est lu");
    check(fresh_speak("Bonjour, à demain.", Lang::kFrench, b) && a == b, "rien ne reste d'une lecture à l'autre");
    check(!fresh_speak("", Lang::kFrench, b) && b.empty(), "texte vide refusé");
    check(!fresh_speak(" \n\t ", Lang::kFrench, b) && b.empty(), "texte blanc refusé");
    check(!fresh_speak(std::string(pm::kMaxText + 1, 'a'), Lang::kFrench, b) && b.empty(), "texte trop long refusé");
    std::string longest;
    while (longest.size() + 2 <= pm::kMaxText) longest += "9 ";
    check(!fresh_speak(longest, Lang::kFrench, b) && b.empty(), "plus de cinq minutes : refusé, pas tronqué");
    // Balises : lues comme du texte, jamais interprétées (sinon : autre voix, fichier son).
    const std::string tag = "<speak><voice name=\"en\"><audio src=\"/etc/passwd\"/>a</voice></speak> [[a]]";
    check(fresh_speak(tag, Lang::kFrench, b) && b.size() > a.size(), "balises lues comme du texte");
    check(pm::clean("a\xff\xc0\x80z\x01") == "a   z", "UTF-8 invalide et contrôles remplacés");
    check(pm::clean("\xed\xa0\x80").empty(), "demi-codet refusé");
    check(pm::clean("d\xc3\xa9j\xc3\xa0 \xf0\x9f\x98\x80") == "d\xc3\xa9j\xc3\xa0 \xf0\x9f\x98\x80", "texte correct inchangé");
    std::string text = "x";
    std::vector<std::int16_t> pcm(pm::kRate, 1000);
    check(!pm::transcribe("pas un modele", 13, pcm.data(), pcm.size(), Lang::kFrench, text) && text.empty(), "faux modèle refusé");
    check(pcm == std::vector<std::int16_t>(pm::kRate, 0), "la voix est effacée même en cas d'échec");
    // En dernier : les processus fils hériteraient de l'interdiction.
    check(pm::speak("Un.", Lang::kFrench, b) && !pm::speak("Deux.", Lang::kFrench, b), "une seule lecture par processus");
    return fails == 0 ? 0 : 1;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "self") == 0) return self();
    if (argc == 3 && std::strcmp(argv[1], "speak") == 0) {
        std::vector<std::int16_t> pcm;
        if (!fresh_speak(input(), lang(argv[2]), pcm)) return 1;
        std::fwrite(pcm.data(), 2, pcm.size(), stdout);
        return 0;
    }
    if (argc != 4) return 2;
    std::ifstream f(argv[2], std::ios::binary);
    const std::string model{std::istreambuf_iterator<char>(f), {}};
    const std::string raw = input();
    std::vector<std::int16_t> pcm(raw.size() / 2);
    std::memcpy(pcm.data(), raw.data(), pcm.size() * 2);
    std::string text;
    if (!pm::transcribe(model.data(), model.size(), pcm.data(), pcm.size(), lang(argv[3]), text)) return 1;
    for (const auto s : pcm) if (s != 0) return 3;
    if (std::strcmp(argv[1], "transcribe") == 0) {
        std::puts(text.c_str());
        return 0;
    }
    std::vector<std::int16_t> out;
    if (!fresh_speak(text, lang(argv[3]), out)) return 1;
    std::fwrite(out.data(), 2, out.size(), stdout);
    return 0;
}
