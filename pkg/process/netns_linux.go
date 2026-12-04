package process

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// InNetns runs fn on a thread in the network namespace at path, so that a process that fn
// starts is in that namespace. Go never starts a thread from a locked thread, so no other
// thread enters the namespace. The thread goes back to its own namespace before it is
// unlocked; a thread that cannot go back stays locked, and Go ends it with the goroutine.
func InNetns(path string, fn func() error) error {
	errs := make(chan error, 1)

	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("opening the network namespace of the thread: %w", err)

			return
		}
		defer origin.Close()

		target, err := os.Open(path)
		if err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("opening network namespace %s: %w", path, err)

			return
		}
		defer target.Close()

		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("entering network namespace %s: %w", path, err)

			return
		}

		err = fn()

		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}

		errs <- err
	}()

	return <-errs
}
