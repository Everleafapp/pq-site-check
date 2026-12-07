package check

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func nameList(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

// kexInitPacket builds an unencrypted SSH KEXINIT packet (RFC 4253 sections 6 and 7.1).
func kexInitPacket(kex, hostKeys string) []byte {
	payload := []byte{msgKexInit}
	payload = append(payload, make([]byte, 16)...)
	for _, l := range []string{kex, hostKeys, "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		payload = append(payload, nameList(l)...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 5, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+pad))
	pkt[4] = byte(pad)
	pkt = append(pkt, payload...)
	return append(pkt, make([]byte, pad)...)
}

func serveSSH(t *testing.T, pre, banner string, pkt []byte) (string, string) {
	t.Helper()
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
			go func() {
				defer c.Close()
				c.Write([]byte(pre + banner + "\r\n"))
				line, _ := bufio.NewReader(c).ReadString('\n')
				if !strings.HasPrefix(line, "SSH-2.0-pq-site-check") {
					return
				}
				c.Write(pkt)
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

// Known answers: fake servers send fixed KEXINIT lists of the three kinds a server can offer (ML-KEM hybrid,
// sntrup761 hybrid only, classical only).
func TestSSHMatrix(t *testing.T) {
	cases := []struct {
		name, kex, verdict, code string
		level                    Level
	}{
		{"ML-KEM hybrid offered", "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,ext-info-s,kex-strict-s-v00@openssh.com", "info", "ssh.mlkem", Good},
		{"sntrup761 hybrid only", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,kex-strict-s-v00@openssh.com", "info", "ssh.sntrup-only", Info},
		{"classical only", "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256", "warn", "ssh.no-hybrid", Warn},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, p := serveSSH(t, "", "SSH-2.0-OpenSSH_test", kexInitPacket(c.kex, "ssh-ed25519,rsa-sha2-512"))
			r := CheckSSH(context.Background(), h, p, Options{Timeout: 3 * time.Second})
			if !r.Reachable {
				t.Fatalf("not reachable: %s", r.Error)
			}
			if r.Banner != "SSH-2.0-OpenSSH_test" || strings.Join(r.Kex, ",") != c.kex || len(r.HostKeys) != 2 {
				t.Fatalf("parsed %+v", r)
			}
			if string(r.Verdict) != c.verdict || codes(r.Findings)[c.code] != c.level {
				t.Fatalf("verdict %s findings %v", r.Verdict, codes(r.Findings))
			}
			if codes(r.Findings)["ssh.classical-hostkey"] != Info {
				t.Fatal("host key finding missing")
			}
		})
	}
}

func TestSSHPreBannerLines(t *testing.T) {
	h, p := serveSSH(t, "Welcome\r\nauthorised use only\r\n", "SSH-2.0-x", kexInitPacket("mlkem768x25519-sha256", "ssh-ed25519"))
	r := CheckSSH(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable || r.Banner != "SSH-2.0-x" {
		t.Fatalf("%+v", r)
	}
}

func TestSSHBadServers(t *testing.T) {
	for name, srv := range map[string]struct {
		banner string
		pkt    []byte
	}{
		"SSH 1":          {"SSH-1.5-old", kexInitPacket("x", "y")},
		"not KEXINIT":    {"SSH-2.0-x", []byte{0, 0, 0, 28, 4, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		"huge length":    {"SSH-2.0-x", []byte{0x7f, 0, 0, 0, 4}},
		"truncated list": {"SSH-2.0-x", []byte{0, 0, 0, 28, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			h, p := serveSSH(t, "", srv.banner, srv.pkt)
			r := CheckSSH(context.Background(), h, p, Options{Timeout: 2 * time.Second})
			if r.Reachable || r.Verdict != Fail {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestKexQuantum(t *testing.T) {
	for n, want := range map[string]Quantum{
		"mlkem768x25519-sha256": Hybrid, "sntrup761x25519-sha512@openssh.com": Hybrid, "mlkem768nistp256-sha256": Hybrid,
		"curve25519-sha256": Classical, "ecdh-sha2-nistp384": Classical, "diffie-hellman-group14-sha256": Classical,
		"ext-info-s": "", "kex-strict-s-v00@openssh.com": "", "foo": Unknown,
	} {
		if got := KexQuantum(n); got != want {
			t.Errorf("%s: %q want %q", n, got, want)
		}
	}
}
