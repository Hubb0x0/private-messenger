// SPDX-License-Identifier: AGPL-3.0-only

// testbridge : pont obfs4 de test (jamais livré). Écoute sur 127.0.0.1, retire obfs4 et transmet les
// octets à l'adresse donnée. Écrit sur la sortie : « adresse cert ».
package main

import (
	"fmt"
	"io"
	"net"
	"os"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/obfs4"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage : testbridge <dossier> <destination>")
		os.Exit(2)
	}
	f, err := new(obfs4.Transport).ServerFactory(os.Args[1], &pt.Args{})
	if err != nil {
		panic(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	cert, _ := f.Args().Get("cert")
	fmt.Println(ln.Addr(), cert)
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			in, err := f.WrapConn(c)
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", os.Args[2])
			if err != nil {
				return
			}
			defer out.Close()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			_, _ = io.Copy(in, out)
		}()
	}
}
