package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/RaoH37/credentials/internal/sshkey"
)

// PromptFunc asks the user for the passphrase of an encrypted key file.
type PromptFunc func(keyPath string) ([]byte, error)

// LoadSigner returns the signer to use for API requests:
//
//   - with ssh-agent running ($SSH_AUTH_SOCK), the agent key matching
//     keyPath (its .pub file), or the only supported key in the agent when
//     keyPath is empty. The private key never leaves the agent;
//   - otherwise the private key file keyPath, decrypted with prompt if it
//     is protected by a passphrase.
//
// The returned closer releases the agent connection.
func LoadSigner(keyPath string, prompt PromptFunc) (ssh.Signer, io.Closer, error) {
	var want ssh.PublicKey
	if keyPath != "" {
		pub, err := readPublicKey(keyPath)
		switch {
		case err == nil:
			want = pub
		case errors.Is(err, os.ErrNotExist) && !strings.HasSuffix(keyPath, ".pub"):
			// No .pub file: the agent key cannot be selected, use the file.
		default:
			return nil, nil, err
		}
	}

	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" && (want != nil || keyPath == "") {
		conn, err := net.Dial("unix", sock)
		if err == nil {
			s, err := agentSigner(agent.NewClient(conn), want)
			if err == nil {
				return s, conn, nil
			}
			conn.Close()
			if keyPath == "" {
				return nil, nil, err
			}
			// The key is not loaded in the agent: fall back to the file.
		} else if keyPath == "" {
			return nil, nil, fmt.Errorf("connect to ssh-agent: %w", err)
		}
	}
	if keyPath == "" {
		return nil, nil, errors.New("no key: set -key (or CREDENTIALS_KEY, or key in the client configuration), or load the key in ssh-agent")
	}
	s, err := fileSigner(strings.TrimSuffix(keyPath, ".pub"), prompt)
	if err != nil {
		return nil, nil, err
	}
	return s, io.NopCloser(nil), nil
}

// readPublicKey reads keyPath.pub (or keyPath itself if it is a .pub file).
func readPublicKey(keyPath string) (ssh.PublicKey, error) {
	path := keyPath
	if !strings.HasSuffix(path, ".pub") {
		path += ".pub"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	k, err := sshkey.Parse(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k.PublicKey(), nil
}

// agentSigner picks the agent key matching want, or the only supported key
// if want is nil.
func agentSigner(ag agent.Agent, want ssh.PublicKey) (ssh.Signer, error) {
	signers, err := ag.Signers()
	if err != nil {
		return nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	var candidates []ssh.Signer
	for _, s := range signers {
		pub := s.PublicKey()
		if want != nil {
			if bytes.Equal(pub.Marshal(), want.Marshal()) {
				return s, nil
			}
			continue
		}
		if supported(pub.Type()) {
			candidates = append(candidates, s)
		}
	}
	switch {
	case want != nil:
		return nil, fmt.Errorf("key %s is not loaded in ssh-agent", ssh.FingerprintSHA256(want))
	case len(candidates) == 1:
		return candidates[0], nil
	case len(candidates) == 0:
		return nil, fmt.Errorf("ssh-agent has no supported key (%s)", strings.Join(sshkey.AllowedTypes, ", "))
	default:
		return nil, errors.New("ssh-agent holds several supported keys: choose one with -key")
	}
}

// fileSigner loads an OpenSSH private key file.
func fileSigner(path string, prompt PromptFunc) (ssh.Signer, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	s, err := ssh.ParsePrivateKey(pem)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if prompt == nil {
			return nil, fmt.Errorf("%s is encrypted: load it in ssh-agent (ssh-add %s)", path, path)
		}
		pass, perr := prompt(path)
		if perr != nil {
			return nil, perr
		}
		s, err = ssh.ParsePrivateKeyWithPassphrase(pem, pass)
		clear(pass)
	}
	if err != nil {
		if strings.Contains(err.Error(), "sk-") {
			return nil, fmt.Errorf("%s: security keys (FIDO) must be used through ssh-agent: ssh-add %s", path, path)
		}
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	if !supported(s.PublicKey().Type()) {
		return nil, fmt.Errorf("%s: key type %q is not supported (%s)", path, s.PublicKey().Type(), strings.Join(sshkey.AllowedTypes, ", "))
	}
	return s, nil
}

func supported(t string) bool {
	for _, a := range sshkey.AllowedTypes {
		if t == a {
			return true
		}
	}
	return false
}
