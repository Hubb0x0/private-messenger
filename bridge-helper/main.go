// SPDX-License-Identifier: AGPL-3.0-only

// pm-obfs4 : déguise la connexion vers un pont Tor avec obfs4, et ne fait rien d'autre.
//
// Lancé par Arti dans un processus à part (« transport enfichable », client seulement). La cryptographie
// et le protocole obfs4 viennent de lyrebird (projet Tor), sans modification. Le programme complet de
// lyrebird n'est pas utilisé : il embarque Snowflake, donc WebRTC (règle 11), et des transports inutiles.
//
// Précautions :
//   - il ne joint que les ponts reçus en argument, sous forme d'empreintes : une autre application du
//     téléphone qui trouve l'écoute locale n'en tire aucune connexion ;
//   - il n'accepte ni nom d'hôte (aucune requête DNS), ni serveur mandataire ;
//   - avant d'ouvrir son écoute, il s'interdit les fichiers, les autres programmes et les autres
//     processus (lockdown.go) : il ne peut pas lire le coffre, même compromis ;
//   - il n'écrit rien, ni fichier ni journal, hormis les trois lignes attendues par Arti ;
//   - il s'arrête quand le facteur s'arrête (fin de l'entrée standard).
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
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/common/socks5"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/base"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/obfs4"
)

const (
	method      = "obfs4"
	maxBridges  = 8
	maxConns    = 32
	dialTimeout = 30 * time.Second
)

// bridgeToken : empreinte d'un pont (adresse, certificat, réglage). Même calcul dans
// transport/src/tor.rs, `bridge_token`.
func bridgeToken(addr netip.AddrPort, cert, iat string) string {
	h := sha256.New()
	ip := addr.Addr().As16()
	h.Write([]byte("pm-obfs4/1\n"))
	h.Write(ip[:])
	h.Write([]byte{byte(addr.Port() >> 8), byte(addr.Port())})
	h.Write([]byte(cert + "\n" + iat))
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
	if len(args) != 2 || len(args["cert"]) != 1 || len(args["iat-mode"]) != 1 {
		return false
	}
	return allowed[bridgeToken(addr, args["cert"][0], args["iat-mode"][0])]
}

func handle(f base.ClientFactory, allowed map[string]bool, conn net.Conn) {
	defer conn.Close()
	req, err := socks5.Handshake(conn)
	if err != nil {
		return
	}
	if !isAllowed(allowed, req.Target, req.Args) {
		_ = req.Reply(socks5.ReplyConnectionNotAllowed)
		return
	}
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

func serve(f base.ClientFactory, allowed map[string]bool, ln net.Listener) {
	slots := make(chan struct{}, maxConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				handle(f, allowed, conn)
			}()
		default:
			conn.Close()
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
	go serve(f, allowed, ln)
	pt.Cmethod(method, socks5.Version(), ln.Addr())
	pt.CmethodsDone()
	_, _ = io.Copy(io.Discard, os.Stdin)
	return nil
}

func main() {
	if run() != nil {
		os.Exit(1)
	}
}
