// SPDX-License-Identifier: AGPL-3.0-only
#include "pm_files.h"

#include <errno.h>
#include <string.h>

#define FILE_ENTRY(symbol, path) extern const unsigned char symbol[], symbol##_end[];
#include "pm_files.def"
#undef FILE_ENTRY

static const struct {
	const char *path;
	const unsigned char *start, *end;
} files[] = {
#define FILE_ENTRY(symbol, path) { path, symbol, symbol##_end },
#include "pm_files.def"
#undef FILE_ENTRY
};

static const char root[] = "/pm/espeak-ng-data";

static int find(const char *path, const unsigned char **start, size_t *size)
{
	if (strncmp(path, root, sizeof root - 1) != 0 || path[sizeof root - 1] != '/')
		return 0;
	for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
		if (strcmp(path + sizeof root, files[i].path) == 0) {
			*start = files[i].start;
			*size = (size_t)(files[i].end - files[i].start);
			return 1;
		}
	}
	return 0;
}

FILE *pm_fopen(const char *path, const char *mode)
{
	const unsigned char *start;
	size_t size;
	if (mode[0] != 'r' || !find(path, &start, &size)) {
		errno = ENOENT;
		return NULL;
	}
	// Lecture seule : le tampon n'est jamais modifié.
	return fmemopen((void *)start, size, "rb");
}

int pm_stat(const char *path, struct stat *out)
{
	const unsigned char *start;
	size_t size;
	memset(out, 0, sizeof *out);
	if (strcmp(path, root) == 0) {
		out->st_mode = S_IFDIR;
		return 0;
	}
	if (!find(path, &start, &size)) {
		errno = ENOENT;
		return -1;
	}
	out->st_mode = S_IFREG;
	out->st_size = (off_t)size;
	return 0;
}

DIR *pm_opendir(const char *path)
{
	(void)path;
	errno = ENOENT;
	return NULL;
}
