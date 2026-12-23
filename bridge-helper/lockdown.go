// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// Constantes du noyau absentes de la bibliothèque standard.
const (
	prSetDumpable   = 4
	prSetNoNewPrivs = 38
	seccompFilter   = 1 // SECCOMP_SET_MODE_FILTER
	seccompTsync    = 1 // SECCOMP_FILTER_FLAG_TSYNC : tous les fils du programme
	retAllow        = 0x7fff0000
	retKill         = 0x80000000                         // tout le processus
	retDeny         = 0x00050000 | uint32(syscall.EPERM) // l'appel échoue
	cloneThread     = 0x00010000
	offNumber       = 0
	offArch         = 4
	offArgs         = 16
)

// closeInherited ferme tout descripteur reçu du facteur, sauf l'entrée et les sorties.
func closeInherited() error {
	dir, err := os.Open("/proc/self/fd")
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	own := int(dir.Fd())
	dir.Close()
	if err != nil {
		return err
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil || fd <= 2 || fd == own {
			continue
		}
		// Les descripteurs du moteur de Go (attente d'événements) sont anonymes : on les garde.
		if to, err := os.Readlink("/proc/self/fd/" + n); err != nil || isAnonymous(to) {
			continue
		}
		_ = syscall.Close(fd)
	}
	return nil
}

func isAnonymous(to string) bool {
	return len(to) >= 10 && to[:10] == "anon_inode"
}

func stmt(code uint16, k uint32) syscall.SockFilter {
	return syscall.SockFilter{Code: code, K: k}
}

func jump(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
	return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// program : liste fermée d'appels système. Tout le reste échoue : ouvrir, lister, effacer ou renommer un
// fichier, lancer un programme, créer un processus, tracer ou signaler un autre processus (même par le noyau), parler à un
// service du système (sockets locales), ouvrir une nouvelle écoute, rendre de la mémoire exécutable.
func program() []syscall.SockFilter {
	const (
		load = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
		eq   = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		set  = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
		and  = syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K
		ret  = syscall.BPF_RET | syscall.BPF_K
	)
	p := []syscall.SockFilter{
		stmt(load, offArch),
		jump(eq, auditArch, 1, 0),
		stmt(ret, retKill),
		stmt(load, offNumber),
	}
	for _, nr := range allowedCalls {
		p = append(p, jump(eq, uint32(nr), 0, 1), stmt(ret, retAllow))
	}
	// Processeurs petit-boutistes : le mot bas de l'argument n est à offArgs + 8 n.
	return append(p,
		// Un nouveau fil, jamais un nouveau processus.
		jump(eq, syscall.SYS_CLONE, 0, 4),
		stmt(load, offArgs),
		jump(set, cloneThread, 0, 1),
		stmt(ret, retAllow),
		stmt(ret, retDeny),
		// Signal à ses propres fils (ordonnanceur de Go), jamais à un autre processus.
		jump(eq, syscall.SYS_TGKILL, 0, 4),
		stmt(load, offArgs),
		jump(eq, uint32(os.Getpid()), 0, 1),
		stmt(ret, retAllow),
		stmt(ret, retDeny),
		// fcntl : drapeaux et copie d'un descripteur seulement. Sans cela, F_SETOWN, F_SETSIG et O_ASYNC font
		// envoyer par le noyau n'importe quel signal à un autre processus de l'application (RT-35).
		jump(eq, syscall.SYS_FCNTL, 0, 10),
		stmt(load, offArgs+8),
		jump(eq, syscall.F_GETFL, 6, 0),
		jump(eq, syscall.F_GETFD, 5, 0),
		jump(eq, syscall.F_SETFD, 4, 0),
		jump(eq, syscall.F_DUPFD_CLOEXEC, 3, 0),
		jump(eq, syscall.F_SETFL, 0, 3),
		stmt(load, offArgs+16),
		jump(set, syscall.O_ASYNC, 1, 0),
		stmt(ret, retAllow),
		stmt(ret, retDeny),
		// Mémoire : jamais exécutable.
		jump(eq, syscall.SYS_MMAP, 1, 0),
		jump(eq, syscall.SYS_MPROTECT, 0, 4),
		stmt(load, offArgs+16),
		jump(set, syscall.PROT_EXEC, 1, 0),
		stmt(ret, retAllow),
		stmt(ret, retDeny),
		// Sockets : TCP sur Internet seulement.
		jump(eq, syscall.SYS_SOCKET, 0, 7),
		stmt(load, offArgs),
		jump(eq, syscall.AF_INET, 1, 0),
		jump(eq, syscall.AF_INET6, 0, 4),
		stmt(load, offArgs+8),
		stmt(and, 0xf),
		jump(eq, syscall.SOCK_STREAM, 0, 1),
		stmt(ret, retAllow),
		stmt(ret, retDeny),
	)
}

// lockDown pose le filtre sur tous les fils. Il ne peut plus être retiré.
func lockDown() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Mémoire illisible par les autres processus de l'application, aucun fichier de panne.
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return e
	}
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	p := program()
	prog := syscall.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	r, _, e := syscall.RawSyscall(sysSeccomp, seccompFilter, seccompTsync, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(p)
	if e != 0 {
		return e
	}
	if r != 0 {
		return errors.New("filtre absent d'un fil")
	}
	return nil
}
