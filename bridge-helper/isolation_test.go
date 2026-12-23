// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Le programme compromis fait envoyer SIGKILL au facteur par le noyau : propriétaire d'une prise (F_SETOWN),
// signal choisi (F_SETSIG), notification (O_ASYNC). RT-35 : `fcntl` était autorisé sans regarder l'argument.
func init() {
	if os.Getenv("PM_PROBE") != "fcntl-kill" {
		return // l'essai commun à toutes les attaques n'a pas de victime à donner
	}
	probes["fcntl-kill"] = func(string) error {
		victim, err := strconv.Atoi(os.Getenv("PM_VICTIM"))
		if err != nil {
			return err
		}
		peer, err := net.ResolveTCPAddr("tcp4", os.Getenv("PM_PEER"))
		if err != nil {
			return err
		}
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		const fSetsig = 10
		for _, c := range [][2]uintptr{
			{syscall.F_SETOWN, uintptr(victim)},
			{fSetsig, uintptr(syscall.SIGKILL)},
			{syscall.F_SETFL, syscall.O_ASYNC},
		} {
			if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), c[0], c[1]); e != 0 {
				return e
			}
		}
		// L'activité sur la prise déclenche le signal.
		return syscall.Connect(fd, &syscall.SockaddrInet4{Port: peer.Port, Addr: [4]byte{127, 0, 0, 1}})
	}
}

func TestTheFilteredHelperCannotSignalAnotherProcess(t *testing.T) {
	victim := exec.Command("sleep", "30")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	died := make(chan error, 1)
	go func() { died <- victim.Wait() }()
	t.Cleanup(func() { _ = victim.Process.Kill() })

	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{
		"PM_PROBE=fcntl-kill", "PM_FILTER=1",
		"PM_VICTIM=" + strconv.Itoa(victim.Process.Pid), "PM_PEER=" + echo(t),
	}
	out, _ := cmd.CombinedOutput()
	select {
	case err := <-died:
		t.Fatalf("un autre processus a été tué malgré le filtre : %v %s", err, out)
	case <-time.After(3 * time.Second):
	}
}

// Une autre application ouvre des connexions muettes : Tor ne doit pas perdre son accès au pont.
func TestIdleLocalConnectionsDoNotLockTorOut(t *testing.T) {
	addr, cert := startBridge(t, echo(t))
	r := start(t, ptEnv(), nil, token(t, addr, cert, "0"))
	for range maxPending {
		c, err := net.Dial("tcp", r.socks)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if _, code := socks(t, r.socks, addr, "cert="+cert+";iat-mode=0"+pm); code != 0 {
		t.Fatalf("Tor est refusé (%#x) : %d connexions muettes occupent toutes les places", code, maxPending)
	}
}

// docs/THREAT_MODEL.md : une autre application ne peut pas se servir du port sans le secret de
// l'installation. Ici elle ne connaît que la ligne du pont (partagée par bien d'autres personnes).
func TestKnowingTheBridgeLineIsNotEnough(t *testing.T) {
	addr, cert := startBridge(t, echo(t))
	r := start(t, ptEnv(), nil, token(t, addr, cert, "0"))
	if _, code := socks(t, r.socks, addr, "cert="+cert+";iat-mode=0"); code == 0 {
		t.Fatal("la ligne du pont suffit : l'autre application sait que ce pont est utilisé ici, et s'en sert")
	}
}
