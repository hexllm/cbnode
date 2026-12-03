//go:build unix

package machine

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
)

// defaultHostMaintenanceLockPath is shared by agent maintenance actions and
// install.sh. The installer uses the same path with flock(1).
const defaultHostMaintenanceLockPath = "/run/cbnode-maintenance.lock"

// DefaultHostMaintenanceLockPath is the exported form of the default host-wide
// maintenance lock path.
const DefaultHostMaintenanceLockPath = defaultHostMaintenanceLockPath

// HostMaintenanceLock serializes host maintenance across processes and across
// AgentOps instances (including a new orchestrator started after a reload). On
// Unix it is backed by flock(2); closing the descriptor releases the lock.
type HostMaintenanceLock struct {
	path string

	mu   sync.Mutex
	file *os.File
	held bool
}

// NewHostMaintenanceLock returns a lock for path. An empty path selects
// defaultHostMaintenanceLockPath.
func NewHostMaintenanceLock(path string) *HostMaintenanceLock {
	if path == "" {
		path = defaultHostMaintenanceLockPath
	}
	return &HostMaintenanceLock{path: path}
}

// TryAcquire attempts to take the host maintenance lock without blocking. It
// returns ok=false when another process or lock instance already holds it. On
// success the caller must invoke release, which is safe to call more than once.
func (l *HostMaintenanceLock) TryAcquire() (release func(), ok bool, err error) {
	path := l.path
	if path == "" {
		path = defaultHostMaintenanceLockPath
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held {
		return nil, false, nil
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("open host maintenance lock %s: %w", path, err)
	}
	// OpenFile's mode only applies on creation; an installer- or
	// administrator-created file may be world-readable. Tighten it so an
	// unprivileged user cannot hold the same inode and block maintenance.
	_ = f.Chmod(0o600)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("lock host maintenance lock %s: %w", path, err)
	}

	l.file = f
	l.held = true
	var once sync.Once
	release = func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.file == nil {
				return
			}
			_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
			_ = l.file.Close()
			l.file = nil
			l.held = false
		})
	}
	return release, true, nil
}
