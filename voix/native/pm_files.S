/* SPDX-License-Identifier: AGPL-3.0-only */
/* Données d'espeak-ng, telles que produites par l'outil compilé depuis les mêmes sources. */
#define FILE_ENTRY(symbol, path) \
	.global symbol ; .global symbol##_end ; .hidden symbol ; .hidden symbol##_end ; \
	.balign 16 ; symbol: ; .incbin path ; symbol##_end: ; .byte 0
	.section .rodata
#include "pm_files.def"
	.section .note.GNU-stack,"",%progbits
