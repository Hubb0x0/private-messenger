// SPDX-License-Identifier: AGPL-3.0-only
// Inclus d'office dans ggml : en cas d'erreur, il lancerait un débogueur externe (règle D12 : aucun
// programme lancé).
#pragma once
#include <unistd.h>
#define fork() (-1)
#define execlp(...) (-1)
