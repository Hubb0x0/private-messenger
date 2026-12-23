// SPDX-License-Identifier: AGPL-3.0-only

// pm-obfs4 : déguise la connexion vers un pont Tor avec obfs4, et ne fait rien d'autre.
//
// Lancé par Arti dans un processus à part (« transport enfichable », client seulement). La cryptographie
// et le protocole obfs4 viennent de lyrebird (projet Tor), sans modification. Le programme complet de
// lyrebird n'est pas utilisé : il embarque Snowflake, donc WebRTC (règle 11), et des transports inutiles.
//
// Précautions :
//   - il ne joint que les ponts reçus en argument, sous forme d'empreintes : une autre application du
//     téléphone qui trouve l'écoute locale n'en tire aucune connexion, même si elle connaît la ligne du
//     pont (un secret propre à l'installation entre dans l'empreinte) ;
//   - il n'accepte ni nom d'hôte (aucune requête DNS), ni serveur mandataire ;
//   - avant d'ouvrir son écoute, il s'interdit les fichiers, les autres programmes et les autres
//     processus (lockdown.go) : il ne peut pas lire le coffre, même compromis ;
//   - il n'écrit rien, ni fichier ni journal, hormis les lignes attendues par Arti, sans aucune donnée ;
//   - il s'arrête quand le facteur ou son client Tor s'arrête (fin de l'entrée standard).
//
// Les deux réglages ci-dessous évitent que Go garde ouverts des fichiers de limites du système.
//
//go:debug containermaxprocs=0
//go:debug updatemaxprocs=0
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/common/socks5"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/base"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/obfs4"
)

const (
	method      = "obfs4"
	maxBridges  = 8
	maxConns    = 32 // demandes de Tor en cours
	maxPending  = 32 // connexions locales qui n'ont encore désigné aucun pont autorisé
	dialTimeout = 30 * time.Second
	statusEvery = 15 * time.Second
)

// bridgeToken : empreinte d'un pont (adresse, certificat, réglage, secret de l'installation). Même calcul dans
// transport/src/tor.rs, `bridge_token`.
func bridgeToken(addr netip.AddrPort, cert, iat, secret string) string {
	h := sha256.New()
	ip := addr.Addr().As16()
	h.Write([]byte("pm-obfs4/1\n"))
	h.Write(ip[:])
	h.Write([]byte{byte(addr.Port() >> 8), byte(addr.Port())})
	h.Write([]byte(cert + "\n" + iat + "\n" + secret))
	return hex.EncodeToString(h.Sum(nil))
}

func parseAllowed(args []string) (map[string]bool, error) {
	if len(args) == 0 || len(args) > maxBridges {
		return nil, errors.New("nombre de ponts")
	}
	allowed := make(map[string]bool, len(args))
	for _, a := range args {
		if b, err := hex.DecodeString(a); err != nil || len(b) != sha256.Size {
			return nil, errors.New("empreinte de pont")
		}
		allowed[a] = true
	}
	return allowed, nil
}

// isAllowed : la demande désigne exactement un des ponts autorisés.
func isAllowed(allowed map[string]bool, target string, args pt.Args) bool {
	addr, err := netip.ParseAddrPort(target)
	if err != nil || addr.Addr().Zone() != "" {
		return false
	}
	if len(args) != 3 || len(args["pm"]) != 1 || len(args["cert"]) != 1 || len(args["iat-mode"]) != 1 {
		return false
	}
	return allowed[bridgeToken(addr, args["cert"][0], args["iat-mode"][0], args["pm"][0])]
}

// gate : places des connexions locales. Celles qui n'ont pas encore désigné un pont autorisé ont leurs propres
// places, et la plus ancienne cède la sienne : une autre application ne peut pas les garder en se taisant.
type gate struct {
	mu      sync.Mutex
	pending []net.Conn
	active  int
}

func (g *gate) enter(conn net.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pending) >= maxPending {
		g.pending[0].Close()
		g.pending = slices.Delete(g.pending, 0, 1)
	}
	g.pending = append(g.pending, conn)
}

// forget retire conn des connexions en attente ; faux si elle a déjà cédé sa place.
func (g *gate) forget(conn net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.Index(g.pending, conn)
	if i < 0 {
		return false
	}
	g.pending = slices.Delete(g.pending, i, i+1)
	return true
}

func (g *gate) start() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active >= maxConns {
		return false
	}
	g.active++
	return true
}

func (g *gate) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
}

func (g *gate) idle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active == 0
}

func handle(f base.ClientFactory, allowed map[string]bool, g *gate, conn net.Conn) {
	defer conn.Close()
	defer g.forget(conn)
	req, err := socks5.Handshake(conn)
	if err != nil {
		return
	}
	if !isAllowed(allowed, req.Target, req.Args) {
		_ = req.Reply(socks5.ReplyConnectionNotAllowed)
		return
	}
	if !g.forget(conn) {
		return
	}
	if !g.start() {
		_ = req.Reply(socks5.ReplyGeneralFailure)
		return
	}
	defer g.stop()
	delete(req.Args, "pm")
	args, err := f.ParseArgs(&req.Args)
	if err != nil {
		_ = req.Reply(socks5.ReplyGeneralFailure)
		return
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	remote, err := f.Dial("tcp", req.Target, dialer.Dial, args)
	if err != nil {
		_ = req.Reply(socks5.ErrorToReplyCode(err))
		return
	}
	defer remote.Close()
	if req.Reply(socks5.ReplySucceeded) != nil {
		return
	}
	// L'une des deux directions finie, tout est fermé : les deux `defer` débloquent l'autre copie.
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, remote); done <- struct{}{} }()
	<-done
}

func serve(f base.ClientFactory, allowed map[string]bool, g *gate, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		g.enter(conn)
		go handle(f, allowed, g, conn)
	}
}

// report écrit une ligne vide de sens quand Tor ne se sert plus du programme. Arti ne remarque l'abandon de son
// client Tor (ponts retirés ou changés) qu'en lisant une ligne ; il ferme alors l'entrée standard.
func report(g *gate) {
	for {
		time.Sleep(statusEvery)
		if g.idle() {
			_, _ = os.Stdout.WriteString("STATUS TRANSPORT=" + method + " STATE=idle\n")
		}
	}
}

func run() error {
	if err := closeInherited(); err != nil {
		return err
	}
	allowed, err := parseAllowed(os.Args[1:])
	if err != nil {
		return err
	}
	info, err := pt.ClientSetup([]string{method})
	if err != nil {
		return err
	}
	if info.ProxyURL != nil {
		return pt.ProxyError("non pris en charge")
	}
	if len(info.MethodNames) != 1 || info.MethodNames[0] != method {
		return errors.New("transport inconnu")
	}
	f, err := new(obfs4.Transport).ClientFactory("")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return pt.CmethodError(method, "écoute")
	}
	// Sans filtre, pas de service : mieux vaut aucune connexion.
	if err := lockDown(); err != nil {
		return pt.CmethodError(method, "filtre")
	}
	g := new(gate)
	go serve(f, allowed, g, ln)
	pt.Cmethod(method, socks5.Version(), ln.Addr())
	pt.CmethodsDone()
	go report(g)
	_, _ = io.Copy(io.Discard, os.Stdin)
	return nil
}

func main() {
	if run() != nil {
		os.Exit(1)
	}
}
