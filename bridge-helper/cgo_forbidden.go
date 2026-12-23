// SPDX-License-Identifier: AGPL-3.0-only

//go:build cgo

package main

// Construire avec CGO_ENABLED=0 : avec la bibliothèque C du système, chaque nouveau fil fait des appels que
// le filtre refuse (lockdown.go), et l'empreinte du programme dépendrait de l'ordinateur qui construit.
var _ = CGO_ENABLED_doit_valoir_0
