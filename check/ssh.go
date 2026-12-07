package check

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SSHResult is what an SSH server offers before any login: its version banner and its key-exchange (KEXINIT) lists.
type SSHResult struct {
	Target    string    `json:"target"`
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`
	Banner    string    `json:"banner,omitempty"`
	Kex       []string  `json:"kex,omitempty"`
	HostKeys  []string  `json:"hostKeys,omitempty"`
	Ciphers   []string  `json:"ciphers,omitempty"`
	Findings  []Finding `json:"findings"`
	Verdict   Level     `json:"verdict"`
	CheckedAt time.Time `json:"checkedAt"`
}

// KexQuantum classifies an SSH key-exchange method name.
func KexQuantum(name string) Quantum {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "ext-info-") || strings.HasPrefix(n, "kex-strict-"):
		return "" // protocol markers, not methods
	case strings.HasPrefix(n, "mlkem") || strings.HasPrefix(n, "sntrup761x25519"):
		return Hybrid
	case strings.HasPrefix(n, "curve25519") || strings.HasPrefix(n, "curve448") || strings.HasPrefix(n, "ecdh-sha2-") ||
		strings.HasPrefix(n, "diffie-hellman-"):
		return Classical
	}
	return Unknown
}

// CheckSSH reads the server's banner and KEXINIT and closes the connection. It sends only its own banner.
func CheckSSH(ctx context.Context, host, port string, o Options) SSHResult {
	addr := net.JoinHostPort(host, port)
	r := SSHResult{Target: addr, CheckedAt: time.Now().UTC()}
	fail := func(err error) SSHResult {
		r.Error = err.Error()
		r.Findings = []Finding{unreachable("SSH", addr, err)}
		r.Verdict = Fail
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	c, err := o.dial(ctx, addr)
	if err != nil {
		return fail(err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	br := bufio.NewReader(c)
	banner, err := readBanner(br)
	if err != nil {
		return fail(err)
	}
	r.Banner = banner
	if _, err := io.WriteString(c, "SSH-2.0-pq-site-check\r\n"); err != nil {
		return fail(err)
	}
	kex, hostKeys, ciphers, err := readKexInit(br)
	if err != nil {
		return fail(err)
	}
	r.Reachable = true
	r.Kex, r.HostKeys, r.Ciphers = kex, hostKeys, ciphers
	r.Findings = sshFindings(r)
	r.Verdict = Worst(r.Findings)
	return r
}

// readBanner skips any lines a server may send before its "SSH-" line (RFC 4253 section 4.2).
func readBanner(br *bufio.Reader) (string, error) {
	for i := 0; i < 20; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("reading banner: %w", err)
		}
		if len(line) > 255 {
			return "", errors.New("banner line too long")
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return line, fmt.Errorf("not SSH 2: %q", line)
			}
			return line, nil
		}
	}
	return "", errors.New("no SSH banner")
}

const msgKexInit = 20

func readKexInit(br *bufio.Reader) (kex, hostKeys, ciphers []string, err error) {
	var hdr [5]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return nil, nil, nil, fmt.Errorf("reading KEXINIT: %w", err)
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := uint32(hdr[4])
	if plen < 1+pad+17 || plen > 35000 {
		return nil, nil, nil, fmt.Errorf("bad packet length %d", plen)
	}
	body := make([]byte, plen-1)
	if _, err = io.ReadFull(br, body); err != nil {
		return nil, nil, nil, fmt.Errorf("reading KEXINIT: %w", err)
	}
	p := body[:plen-1-pad]
	if p[0] != msgKexInit {
		return nil, nil, nil, fmt.Errorf("expected KEXINIT, got message %d", p[0])
	}
	p = p[17:] // type and 16-byte cookie
	lists := make([][]string, 0, 4)
	for i := 0; i < 4; i++ {
		if len(p) < 4 {
			return nil, nil, nil, errors.New("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if uint32(len(p)-4) < n {
			return nil, nil, nil, errors.New("truncated KEXINIT")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		if s == "" {
			lists = append(lists, nil)
		} else {
			lists = append(lists, strings.Split(s, ","))
		}
	}
	return lists[0], lists[1], lists[2], nil
}

func sshFindings(r SSHResult) []Finding {
	var mlkem, sntrup []string
	for _, k := range r.Kex {
		if KexQuantum(k) != Hybrid {
			continue
		}
		if strings.HasPrefix(k, "mlkem") {
			mlkem = append(mlkem, k)
		} else {
			sntrup = append(sntrup, k)
		}
	}
	var fs []Finding
	switch {
	case len(mlkem) > 0:
		fs = append(fs, Finding{
			Level: Good, Code: "ssh.mlkem",
			Title: "SSH offers ML-KEM hybrid key exchange",
			Plain: fmt.Sprintf("The server offers %s. OpenSSH 10.0 and later clients prefer it by default (https://www.openssh.com/releasenotes.html), and a session using it stays safe while either X25519 or ML-KEM holds.", strings.Join(mlkem, ", ")),
		})
	case len(sntrup) > 0:
		fs = append(fs, Finding{
			Level: Info, Code: "ssh.sntrup-only",
			Title: "SSH offers a hybrid key exchange, but not ML-KEM",
			Plain: fmt.Sprintf("The server offers %s (Streamlined NTRU Prime + X25519). That is post-quantum hybrid, but not the NIST-standard ML-KEM.", strings.Join(sntrup, ", ")),
			Fix:   []string{"Upgrade to OpenSSH 9.9 or later, which adds mlkem768x25519-sha256 (release notes: https://www.openssh.com/releasenotes.html)."},
		})
	default:
		fs = append(fs, Finding{
			Level: Warn, Code: "ssh.no-hybrid",
			Title: "SSH key exchange is classical only",
			Plain: "The server offers no post-quantum hybrid key exchange. Someone who records SSH sessions today could decrypt them once a large quantum computer exists.",
			Fix: []string{
				"Upgrade OpenSSH: 9.0 made the sntrup761x25519 hybrid the default and 9.9 added mlkem768x25519-sha256 (release notes: https://www.openssh.com/releasenotes.html).",
				"If KexAlgorithms is set in sshd_config, add mlkem768x25519-sha256 and sntrup761x25519-sha512@openssh.com in front of the classical methods.",
			},
		})
	}
	classicalKeys := 0
	for _, k := range r.HostKeys {
		if !strings.Contains(strings.ToLower(k), "mldsa") && !strings.Contains(strings.ToLower(k), "slh") {
			classicalKeys++
		}
	}
	if classicalKeys > 0 && classicalKeys == len(r.HostKeys) {
		fs = append(fs, Finding{
			Level: Info, Code: "ssh.classical-hostkey",
			Title: "Host keys are classical",
			Plain: fmt.Sprintf("Host key types offered: %s. Faking a host key needs a quantum computer during the connection, so this is less urgent than key exchange.", strings.Join(r.HostKeys, ", ")),
		})
	}
	return fs
}
