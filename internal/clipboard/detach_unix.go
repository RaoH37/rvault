//go:build unix

package clipboard

import "syscall"

// detached starts the process in a new session, without a controlling
// terminal: closing the terminal or Ctrl-C does not stop it.
func detached() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
