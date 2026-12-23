// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var helper, bridge string

func TestMain(m *testing.M) {
	// Essais du filtre : ce même binaire se relance, pose le filtre puis tente l'interdit.
	if what := os.Getenv("PM_PROBE"); what != "" {
		probe(what)
		return
	}
	dir, err := os.MkdirTemp("", "pm-obfs4")
	if err != nil {
		panic(err)
	}
	helper, bridge = filepath.Join(dir, "helper"), filepath.Join(dir, "bridge")
	for out, pkg := range map[string]string{helper: ".", bridge: "./internal/testbridge"} {
		if b, err := exec.Command("go", "build", "-o", out, pkg).CombinedOutput(); err != nil {
			panic(string(b))
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// echo : destination finale, renvoie ce qu'elle reçoit.
func echo(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func startBridge(t *testing.T, dest string) (addr, cert string) {
	cmd := exec.Command(bridge, t.TempDir(), dest)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(line)
	return f[0], f[1]
}

func ptEnv(extra ...string) []string {
	return append([]string{
		"TOR_PT_MANAGED_TRANSPORT_VER=1",
		"TOR_PT_CLIENT_TRANSPORTS=obfs4",
		"TOR_PT_EXIT_ON_STDIN_CLOSE=1",
		"TOR_PT_STATE_LOCATION=/nonexistent/pm",
	}, extra...)
}

type running struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	socks string
	lines []string
	done  chan struct{}
}

func start(t *testing.T, env []string, files []*os.File, args ...string) *running {
	cmd := exec.Command(helper, args...)
	cmd.Env = env
	cmd.ExtraFiles = files
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := &running{cmd: cmd, in: in, done: make(chan struct{})}
	s := bufio.NewScanner(out)
	for s.Scan() {
		r.lines = append(r.lines, s.Text())
		if f := strings.Fields(s.Text()); len(f) == 4 && f[0] == "CMETHOD" {
			r.socks = f[3]
		}
		if s.Text() == "CMETHODS DONE" {
			break
		}
	}
	go func() { _, _ = io.Copy(io.Discard, out); _ = cmd.Wait(); close(r.done) }()
	t.Cleanup(func() { in.Close(); _ = cmd.Process.Kill(); <-r.done })
	return r
}

// pm : secret de l'installation, réglage de plus que le facteur ajoute à la ligne du pont.
const pm = ";pm=0123456789abcdef0123456789abcdef"

func token(t *testing.T, addr, cert, iat string) string {
	a, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return bridgeToken(a, cert, iat, pm[len(";pm="):])
}

// socks : demande SOCKS5 avec les arguments du transport ; rend le code de réponse.
func socks(t *testing.T, proxy, target, args string) (net.Conn, byte) {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	b := make([]byte, 64)
	_, _ = c.Write([]byte{5, 1, 2})
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[1] != 2 {
		return c, 0xff
	}
	user, pass := args, "\x00"
	if len(user) > 255 {
		user, pass = args[:255], args[255:]
	}
	m := append([]byte{1, byte(len(user))}, user...)
	m = append(append(m, byte(len(pass))), pass...)
	_, _ = c.Write(m)
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[1] != 0 {
		return c, 0xff
	}
	if host, port, err := net.SplitHostPort(target); err == nil && net.ParseIP(host) == nil {
		var p uint16
		_, _ = fmt.Sscan(port, &p)
		m = append(append([]byte{5, 1, 0, 3, byte(len(host))}, host...), byte(p>>8), byte(p))
	} else {
		a := netip.MustParseAddrPort(target)
		typ := byte(1)
		if a.Addr().Is6() {
			typ = 4
		}
		m = append(append([]byte{5, 1, 0, typ}, a.Addr().AsSlice()...), byte(a.Port()>>8), byte(a.Port()))
	}
	_, _ = c.Write(m)
	if _, err := io.ReadFull(c, b[:10]); err != nil {
		return c, 0xff
	}
	return c, b[1]
}

func TestTrafficGoesThroughAnAllowedBridge(t *testing.T) {
	addr, cert := startBridge(t, echo(t))
	r := start(t, ptEnv(), nil, token(t, addr, cert, "0"))
	c, code := socks(t, r.socks, addr, "cert="+cert+";iat-mode=0"+pm)
	if code != 0 {
		t.Fatalf("refusé : %d", code)
	}
	msg := bytes.Repeat([]byte("bonjour "), 20_000)
	go func() { _, _ = c.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatal("contenu altéré", err)
	}
}

// Une autre application du téléphone peut joindre l'écoute locale : elle n'en tire aucune connexion.
func TestAnythingButAnAllowedBridgeIsRefused(t *testing.T) {
	addr, cert := startBridge(t, echo(t))
	other, otherCert := startBridge(t, echo(t))
	r := start(t, ptEnv(), nil, token(t, addr, cert, "0"))
	port := addr[strings.LastIndex(addr, ":"):]
	for name, c := range map[string][2]string{
		"autre pont":       {other, "cert=" + otherCert + ";iat-mode=0" + pm},
		"autre certificat": {addr, "cert=" + otherCert + ";iat-mode=0" + pm},
		"autre adresse":    {other, "cert=" + cert + ";iat-mode=0" + pm},
		"autre réglage":    {addr, "cert=" + cert + ";iat-mode=1" + pm},
		"argument en plus": {addr, "cert=" + cert + ";iat-mode=0;x=y" + pm},
		"argument double":  {addr, "cert=" + cert + ";iat-mode=0;iat-mode=0" + pm},
		"sans secret":      {addr, "cert=" + cert + ";iat-mode=0"},
		"autre secret":     {addr, "cert=" + cert + ";iat-mode=0;pm=" + strings.Repeat("0", 32)},
		"sans certificat":  {addr, "iat-mode=0" + pm},
		"nom d'hôte (DNS)": {"localhost" + port, "cert=" + cert + ";iat-mode=0" + pm},
	} {
		if _, code := socks(t, r.socks, c[0], c[1]); code == 0 {
			t.Errorf("%s : accepté", name)
		}
	}
	if _, code := socks(t, r.socks, addr, "cert="+cert+";iat-mode=0"+pm); code != 0 {
		t.Error("le vrai pont est refusé ensuite")
	}
}

func TestBadStartsOpenNothing(t *testing.T) {
	good := strings.Repeat("ab", 32)
	for name, c := range map[string]struct {
		env  []string
		args []string
	}{
		"sans pont":          {ptEnv(), nil},
		"jeton invalide":     {ptEnv(), []string{"zz"}},
		"jeton trop court":   {ptEnv(), []string{good[2:]}},
		"trop de ponts":      {ptEnv(), strings.Fields(strings.Repeat(good+" ", maxBridges+1))},
		"serveur mandataire": {ptEnv("TOR_PT_PROXY=socks5://127.0.0.1:1"), []string{good}},
		"hors d'Arti":        {nil, []string{good}},
		"autre transport":    {append(ptEnv(), "TOR_PT_CLIENT_TRANSPORTS=snowflake"), []string{good}},
	} {
		r := start(t, c.env, nil, c.args...)
		if r.socks != "" {
			t.Errorf("%s : une écoute est ouverte", name)
		}
		select {
		case <-r.done:
			if r.cmd.ProcessState.ExitCode() == 0 {
				t.Errorf("%s : sortie sans erreur", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s : toujours en marche", name)
		}
	}
}

// Le facteur meurt (même tué) : le tube se ferme, le programme s'arrête.
func TestItStopsWithItsParent(t *testing.T) {
	r := start(t, ptEnv(), nil, strings.Repeat("ab", 32))
	if r.socks == "" {
		t.Fatal(r.lines)
	}
	r.in.Close()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("toujours en marche")
	}
}

// Rien n'est écrit : ni adresse, ni fichier d'état, ni descripteur hérité du facteur.
func TestItSaysNothingAndInheritsNothing(t *testing.T) {
	secret, err := os.Create(filepath.Join(t.TempDir(), "coffre"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	addr, cert := startBridge(t, echo(t))
	state := t.TempDir()
	r := start(t, append(ptEnv(), "TOR_PT_STATE_LOCATION="+state), []*os.File{secret}, token(t, addr, cert, "0"))
	if _, code := socks(t, r.socks, addr, "cert="+cert+";iat-mode=0"+pm); code != 0 {
		t.Fatal(code)
	}
	if len(r.lines) != 3 || strings.Contains(strings.Join(r.lines, " "), cert) {
		t.Fatal(r.lines)
	}
	if e, _ := os.ReadDir(state); len(e) != 0 {
		t.Fatal("fichier d'état écrit")
	}
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", r.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		to, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", r.cmd.Process.Pid, fd.Name()))
		if strings.HasPrefix(to, "/") && to != "/dev/null" {
			t.Errorf("descripteur ouvert : %s", to)
		}
	}
	st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", r.cmd.Process.Pid))
	if !bytes.Contains(st, []byte("Seccomp:\t2")) || !bytes.Contains(st, []byte("NoNewPrivs:\t1")) {
		t.Error("filtre absent du programme en marche")
	}
}

// Attaque : du code hostile dans le programme (faille d'obfs4) cherche le coffre ou s'échappe.
var probes = map[string]func(path string) error{
	"read":   func(p string) error { _, err := os.ReadFile(p); return err },
	"write":  func(p string) error { return os.WriteFile(p+".x", nil, 0o600) },
	"delete": func(p string) error { return os.Remove(p) },
	"rename": func(p string) error { return os.Rename(p, p+".y") },
	"list":   func(p string) error { _, err := os.ReadDir(filepath.Dir(p)); return err },
	"stat":   func(p string) error { _, err := os.Stat(p); return err },
	// `false` rend 1, comme un essai réussi : si exec passe, le test échoue.
	"exec":    func(string) error { return syscall.Exec("/bin/false", []string{"false"}, nil) },
	"fork":    func(string) error { return exec.Command("/bin/true").Run() },
	"unix":    func(string) error { _, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); return err },
	"netlink": func(string) error { _, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, 0); return err },
	"udp":     func(string) error { _, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0); return err },
	"listen":  func(string) error { _, err := net.Listen("tcp", "127.0.0.1:0"); return err },
	// PTRACE_TRACEME : s'attacher au parent le figerait, et le test avec lui.
	"ptrace": func(string) error {
		if _, _, e := syscall.RawSyscall(syscall.SYS_PTRACE, 0, 0, 0); e != 0 {
			return e
		}
		return nil
	},
	"kill": func(string) error { return syscall.Kill(os.Getppid(), 0) },
	"code": func(string) error {
		_, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		return err
	},
}

func probe(what string) {
	if os.Getenv("PM_FILTER") == "1" {
		if err := lockDown(); err != nil {
			fmt.Println("filtre", err)
			os.Exit(3)
		}
	}
	// Sur plusieurs fils : le filtre doit valoir pour tous.
	errs := make(chan error)
	for range 4 {
		go func() { errs <- probes[what](os.Getenv("PM_TARGET")) }()
		if err := <-errs; err == nil {
			os.Exit(1)
		}
	}
	os.Exit(0)
}

func TestTheFilterKeepsHostileCodeAwayFromTheVault(t *testing.T) {
	for what := range probes {
		for _, on := range []string{"0", "1"} {
			target := filepath.Join(t.TempDir(), "coffre")
			if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0])
			cmd.Env = []string{"PM_PROBE=" + what, "PM_FILTER=" + on, "PM_TARGET=" + target}
			out, err := cmd.CombinedOutput()
			blocked := err == nil
			if on == "1" && !blocked {
				t.Errorf("%s : possible malgré le filtre (%v %s)", what, err, out)
			}
			if on == "0" && blocked {
				t.Errorf("%s : déjà impossible sans filtre, essai sans valeur", what)
			}
		}
	}
}

// Valeurs communes avec transport/src/tor.rs (`the_token_matches_the_helper`).
func TestTokenMatchesTheCourier(t *testing.T) {
	const cert = "ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw"
	if got := token(t, "192.0.2.66:443", cert, "0"); got != "be1446a91c1acfbe0a0a583f173e31524e1e7a52aa92a35f20d1718b88994579" {
		t.Error(got)
	}
	if got := token(t, "[2001:db8::42]:9001", cert, "1"); got != "b7b6efec8d2a85ec9248329348b01953efd8ba3d74f281bf02e772d6a42d3118" {
		t.Error(got)
	}
}
