//go:build !unix

package machine

import "sync"

// defaultHostMaintenanceLockPath is shared by agent maintenance actions and
// install.sh. The installer uses the same path with flock(1).
const defaultHostMaintenanceLockPath = "/run/cbnode-maintenance.lock"

// DefaultHostMaintenanceLockPath is the exported form of the default host-wide
// maintenance lock path.
const DefaultHostMaintenanceLockPath = defaultHostMaintenanceLockPath

// HostMaintenanceLock serializes host maintenance across AgentOps instances on
// platforms without flock(2). It is a process-local no-op with respect to the
// filesystem: it keeps the same TryAcquire contract so callers compile and
// behave consistently.
type HostMaintenanceLock struct {
	path string
}

// NewHostMaintenanceLock returns a lock for path. An empty path selects
// defaultHostMaintenanceLockPath.
func NewHostMaintenanceLock(path string) *HostMaintenanceLock {
	if path == "" {
		path = defaultHostMaintenanceLockPath
	}
	return &HostMaintenanceLock{path: path}
}

// fallbackHostLocks is keyed by path so different lock paths stay independent
// while every lock object for the same path shares the process-local exclusion.
var fallbackHostLocks = struct {
	sync.Mutex
	held map[string]bool
}{held: make(map[string]bool)}

// TryAcquire attempts to take the process-local maintenance lock without
// blocking. It returns ok=false when another lock object for the same path
// already holds it. On success the caller must invoke release, which is safe to
// call more than once.
func (l *HostMaintenanceLock) TryAcquire() (release func(), ok bool, err error) {
	path := l.path
	if path == "" {
		path = defaultHostMaintenanceLockPath
	}

	fallbackHostLocks.Lock()
	defer fallbackHostLocks.Unlock()
	if fallbackHostLocks.held[path] {
		return nil, false, nil
	}
	fallbackHostLocks.held[path] = true

	var once sync.Once
	release = func() {
		once.Do(func() {
			fallbackHostLocks.Lock()
			defer fallbackHostLocks.Unlock()
			delete(fallbackHostLocks.held, path)
		})
	}
	return release, true, nil
}
