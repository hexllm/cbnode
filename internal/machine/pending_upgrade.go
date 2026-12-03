package machine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// defaultPendingUpgradePath is the persistent marker written after a release
// binary has been replaced but before the process restarts. The next start of
// the new binary reads it to confirm that the target version is actually
// running.
const defaultPendingUpgradePath = "/var/lib/cbnode/upgrade-pending.json"

// PendingUpgrade records one binary replacement waiting for the restarted
// process to confirm it is running TargetVersion.
type PendingUpgrade struct {
	RequestID     string    `json:"request_id"`
	TargetVersion string    `json:"target_version"`
	StartedAt     time.Time `json:"started_at"`
}

// pendingUpgradeFile resolves the empty path to the production default so
// callers can omit configuration while tests use isolated paths.
func pendingUpgradeFile(path string) string {
	if path == "" {
		return defaultPendingUpgradePath
	}
	return path
}

// LoadPendingUpgrade reads the pending upgrade marker. A missing file is not
// an error and returns (nil, nil).
func LoadPendingUpgrade(path string) (*PendingUpgrade, error) {
	data, err := os.ReadFile(pendingUpgradeFile(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read pending upgrade: %w", err)
	}
	var p PendingUpgrade
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse pending upgrade: %w", err)
	}
	return &p, nil
}

// SavePendingUpgrade atomically persists p with 0600 permissions. The temp file
// lives beside the target so the final rename stays on one filesystem.
func SavePendingUpgrade(path string, p PendingUpgrade) error {
	path = pendingUpgradeFile(path)
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode pending upgrade: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pending upgrade dir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".upgrade-pending-*")
	if err != nil {
		return fmt.Errorf("create pending upgrade: %w", err)
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("chmod pending upgrade: %w", err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return fmt.Errorf("write pending upgrade: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync pending upgrade: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close pending upgrade: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("publish pending upgrade: %w", err)
	}
	renamed = true
	return nil
}

// ClearPendingUpgrade removes the marker. A missing file is treated as already
// cleared so cleanup is idempotent.
func ClearPendingUpgrade(path string) error {
	if err := os.Remove(pendingUpgradeFile(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("clear pending upgrade: %w", err)
	}
	return nil
}
