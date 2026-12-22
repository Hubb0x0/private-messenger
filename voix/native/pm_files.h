// SPDX-License-Identifier: AGPL-3.0-only
// Inclus d'office dans espeak-ng : ses accès aux fichiers deviennent des lectures de données incluses dans
// la bibliothèque. Le processus isolé n'a donc aucun fichier à ouvrir, et espeak-ng n'en ouvre aucun.
#pragma once
#include <dirent.h>
#include <stdio.h>
#include <sys/stat.h>
#ifdef __cplusplus
extern "C" {
#endif
FILE *pm_fopen(const char *path, const char *mode);
int pm_stat(const char *path, struct stat *out);
DIR *pm_opendir(const char *path);
#ifdef __cplusplus
}
#endif
#define fopen(path, mode) pm_fopen(path, mode)
#define stat(path, out) pm_stat(path, out)
#define opendir(path) pm_opendir(path)
