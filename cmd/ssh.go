//go:build darwin && cgo

package cmd

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"github.com/will-sa/keyvault/internal/keychain"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const sshKeyMaxSize = 1 << 20

type sshKey struct {
	name    string
	comment string
	public  ssh.PublicKey
	signer  ssh.Signer
}

// vaultAgent is deliberately read-only. Private keys are loaded from the
// keychain when the agent starts and are never exposed through the agent
// protocol. SSH clients only receive public keys and signatures.
type vaultAgent struct {
	mu      sync.RWMutex
	keys    []sshKey
	lastUse atomic.Int64
}

func (a *vaultAgent) touch() { a.lastUse.Store(time.Now().UnixNano()) }

func (a *vaultAgent) List() ([]*agent.Key, error) {
	a.touch()
	a.mu.RLock()
	defer a.mu.RUnlock()
	keys := make([]*agent.Key, 0, len(a.keys))
	for _, k := range a.keys {
		keys = append(keys, &agent.Key{Format: k.public.Type(), Blob: k.public.Marshal(), Comment: k.comment})
	}
	return keys, nil
}

func (a *vaultAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	a.touch()
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, k := range a.keys {
		if string(k.public.Marshal()) == string(key.Marshal()) {
			return k.signer.Sign(rand.Reader, data)
		}
	}
	return nil, errors.New("keyvault ssh agent: key not found")
}

func (a *vaultAgent) Add(agent.AddedKey) error { return errors.New("keyvault ssh agent is read-only") }
func (a *vaultAgent) Remove(ssh.PublicKey) error {
	return errors.New("keyvault ssh agent is read-only")
}
func (a *vaultAgent) RemoveAll() error { return errors.New("keyvault ssh agent is read-only") }
func (a *vaultAgent) Lock([]byte) error {
	return errors.New("keyvault ssh agent is locked by Touch ID and keychain timeout")
}
func (a *vaultAgent) Unlock([]byte) error {
	return errors.New("keyvault ssh agent is unlocked by Touch ID and keychain timeout")
}

func (a *vaultAgent) Signers() ([]ssh.Signer, error) {
	a.touch()
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]ssh.Signer, 0, len(a.keys))
	for _, k := range a.keys {
		out = append(out, k.signer)
	}
	return out, nil
}

func loadSSHAgentKeys() ([]sshKey, error) {
	names, err := keychain.Names()
	if err != nil {
		return nil, err
	}
	var out []sshKey
	for _, name := range names {
		if !strings.HasPrefix(name, "ssh/") {
			continue
		}
		value, err := keychain.Get(name)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		private, err := ssh.ParseRawPrivateKey([]byte(value))
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w (encrypted private keys are not supported by the agent yet)", name, err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			return nil, fmt.Errorf("loading %s: %w", name, err)
		}
		out = append(out, sshKey{name: name, comment: name, public: signer.PublicKey(), signer: signer})
	}
	if len(out) == 0 {
		return nil, errors.New("no SSH keys in keyvault (use: keyvault ssh import <private-key>)")
	}
	return out, nil
}

func defaultSSHAgentSocket() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cache, "keyvault", "ssh-agent.sock"), nil
}

func runSSHAgent(cmd *cobra.Command, _ []string) error {
	socket, _ := cmd.Flags().GetString("socket")
	idle, _ := cmd.Flags().GetDuration("idle-timeout")
	if socket == "" {
		var err error
		socket, err = defaultSSHAgentSocket()
		if err != nil {
			return err
		}
	}
	ensureApproved()
	keys, err := loadSSHAgentKeys()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		return err
	}
	if st, err := os.Lstat(socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a Unix socket", socket)
		}
		if err := os.Remove(socket); err != nil {
			return fmt.Errorf("removing old agent socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", socket, err)
	}
	defer func() { _ = listener.Close(); _ = os.Remove(socket) }()
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}

	va := &vaultAgent{keys: keys}
	va.touch()
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer stop()
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	if idle > 0 {
		go func() {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-t.C:
					if now.Sub(time.Unix(0, va.lastUse.Load())) >= idle {
						stop()
						return
					}
				}
			}
		}()
	}
	fmt.Fprintf(os.Stderr, "SSH agent listening on %s (%d key(s), idle timeout %s)\n", socket, len(keys), idle)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				break
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := agent.ServeAgent(va, conn); err != nil && !errors.Is(err, io.EOF) {
				fmt.Fprintln(os.Stderr, "keyvault ssh agent:", err)
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	return nil
}

var sshCmd = &cobra.Command{Use: "ssh", Short: "Store SSH keys and provide a Touch ID-backed SSH agent"}

var sshImportCmd = &cobra.Command{
	Use: "import <private-key>", Short: "Store an SSH private key in the keychain",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		if len(data) == 0 || len(data) > sshKeyMaxSize {
			return errors.New("SSH private key must be between 1 byte and 1 MiB")
		}
		name, _ := cmd.Flags().GetString("name")
		if name == "" {
			name = "ssh/" + filepath.Base(args[0])
		}
		if !strings.HasPrefix(name, "ssh/") {
			name = "ssh/" + name
		}
		ensureApproved()
		if err := keychain.Set(name, string(data)); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Stored %s.\n", name)
		return nil
	},
}

var sshAgentCmd = &cobra.Command{Use: "agent", Short: "Run a read-only SSH agent unlocked by Touch ID", RunE: runSSHAgent}

func init() {
	sshImportCmd.Flags().String("name", "", "keychain name (default: ssh/<filename>)")
	sshAgentCmd.Flags().String("socket", "", "Unix socket path")
	sshAgentCmd.Flags().Duration("idle-timeout", 15*time.Minute, "exit after this long without an SSH request (0 disables)")
	sshCmd.AddCommand(sshImportCmd, sshAgentCmd)
	rootCmd.AddCommand(sshCmd)
}
