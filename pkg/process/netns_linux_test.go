package process_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/pkg/process"
)

func netnsOf(t *testing.T, pid string) string {
	t.Helper()

	ns, err := os.Readlink(filepath.Join("/proc", pid, "ns/net"))
	g.Expect(err).NotTo(g.HaveOccurred())

	return ns
}

// TestInNetns starts processes in the network namespace of another process, as the Cloud
// Hypervisor provider starts a microVM in its namespace, and checks that every thread of
// the test is back in its own namespace.
func TestInNetns(t *testing.T) {
	g.RegisterTestingT(t)

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	holder := exec.Command("sleep", "60")
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}

	if err := holder.Start(); err != nil {
		t.Skipf("making a network namespace: %v", err)
	}

	t.Cleanup(func() {
		_ = holder.Process.Kill()
		_, _ = holder.Process.Wait()
	})

	target := netnsOf(t, fmt.Sprint(holder.Process.Pid))
	own := netnsOf(t, "self")
	g.Expect(target).NotTo(g.Equal(own))

	path := filepath.Join("/proc", fmt.Sprint(holder.Process.Pid), "ns/net")

	for name, start := range map[string]func(*exec.Cmd) error{
		"attached": func(cmd *exec.Cmd) error { return cmd.Start() },
		"detached": process.DetachedStart,
	} {
		t.Run(name, func(t *testing.T) {
			g.RegisterTestingT(t)

			for range 20 {
				cmd := exec.Command("sleep", "60")
				g.Expect(process.InNetns(path, func() error { return start(cmd) })).To(g.Succeed())
				g.Expect(netnsOf(t, fmt.Sprint(cmd.Process.Pid))).To(g.Equal(target))
				g.Expect(cmd.Process.Kill()).To(g.Succeed())
			}

			threads, err := os.ReadDir("/proc/self/task")
			g.Expect(err).NotTo(g.HaveOccurred())

			for _, thread := range threads {
				g.Expect(netnsOf(t, "self/task/"+thread.Name())).To(g.Equal(own), "thread %s", thread.Name())
			}
		})
	}
}

func TestInNetnsMissingNamespace(t *testing.T) {
	g.RegisterTestingT(t)

	err := process.InNetns(filepath.Join(t.TempDir(), "missing"), func() error {
		t.Fatal("fn ran outside the namespace")

		return nil
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("opening network namespace")))
}
