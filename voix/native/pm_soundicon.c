// SPDX-License-Identifier: AGPL-3.0-only
// Remplace soundicon.c d'espeak-ng, qui lit des fichiers sonores et crée un fichier temporaire : sans objet ici.
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

#include "soundicon.h"

int n_soundicon_tab = 0;
SOUND_ICON soundicon_tab[N_SOUNDICON_TAB];

int LookupSoundicon(int c)
{
	(void)c;
	return -1;
}

int LoadSoundFile2(const char *fname)
{
	(void)fname;
	return -1;
}
