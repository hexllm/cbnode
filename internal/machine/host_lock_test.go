package machine

import (
	"path/filepath"
	"testing"
)

func TestHostMaintenanceLockExcludesSecondHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbnode-maintenance.lock")
	lock := NewHostMaintenanceLock(path)

	release, ok, err := lock.TryAcquire()
	if err != nil {
		t.Fatalf("first TryAcquire: %v", err)
	}
	if !ok || release == nil {
		t.Fatalf("first TryAcquire ok=%v release-nil=%v, want acquired release func", ok, release == nil)
	}
	defer release()

	// A second attempt on the same lock object must lose before it even
	// reaches the filesystem.
	if _, ok, err := lock.TryAcquire(); err != nil {
		t.Fatalf("second TryAcquire on same lock: %v", err)
	} else if ok {
		t.Fatal("second TryAcquire on same lock succeeded, want excluded")
	}

	// A separate lock object for the same path represents another AgentOps
	// instance (or a reloaded orchestrator) and must be excluded as well.
	other := NewHostMaintenanceLock(path)
	if _, ok, err := other.TryAcquire(); err != nil {
		t.Fatalf("TryAcquire via second lock object: %v", err)
	} else if ok {
		t.Fatal("second lock object acquired the same path, want excluded")
	}

	release()
	reacquired, ok, err := lock.TryAcquire()
	if err != nil {
		t.Fatalf("reacquire after release: %v", err)
	}
	if !ok || reacquired == nil {
		t.Fatal("reacquire after release failed")
	}
	defer reacquired()
}

func TestHostMaintenanceLockDifferentPathsAreIndependent(t *testing.T) {
	dir := t.TempDir()
	lockA := NewHostMaintenanceLock(filepath.Join(dir, "a.lock"))
	lockB := NewHostMaintenanceLock(filepath.Join(dir, "b.lock"))

	releaseA, ok, err := lockA.TryAcquire()
	if err != nil {
		t.Fatalf("acquire path A: %v", err)
	}
	if !ok {
		t.Fatal("path A not acquired")
	}
	defer releaseA()

	releaseB, ok, err := lockB.TryAcquire()
	if err != nil {
		t.Fatalf("acquire path B: %v", err)
	}
	if !ok {
		t.Fatal("path B was excluded by path A, want independent locks")
	}
	defer releaseB()
}
