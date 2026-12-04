package routed

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// createNamespace makes a network namespace and bind mounts it at path, as `ip netns add`
// does. The namespace stays while the mount does, or while a process is in it.
func createNamespace(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("making the directory of network namespace %s: %w", path, err)
	}

	file, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return fmt.Errorf("making the mount point of network namespace %s: %w", path, err)
	}

	_ = file.Close()

	errs := make(chan error, 1)

	// The thread enters the new namespace, so it runs locked and goes back before it is
	// unlocked. A thread that cannot go back stays locked, and Go ends it with the goroutine.
	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			errs <- err

			return
		}
		defer origin.Close()

		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("making a network namespace: %w", err)

			return
		}

		err = unix.Mount("/proc/thread-self/ns/net", path, "none", unix.MS_BIND, "")
		if err != nil {
			err = fmt.Errorf("mounting network namespace %s: %w", path, err)
		}

		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}

		errs <- err
	}()

	if err := <-errs; err != nil {
		return errors.Join(err, os.Remove(path))
	}

	return nil
}

// removeNamespace unmounts the network namespace at path and removes its mount point. The
// namespace goes once no process is in it. It does nothing if path does not exist.
func removeNamespace(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err := unix.Unmount(path, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("unmounting network namespace %s: %w", path, err)
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing the mount point of network namespace %s: %w", path, err)
	}

	return nil
}
