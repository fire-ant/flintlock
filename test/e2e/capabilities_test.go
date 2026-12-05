//go:build e2e
// +build e2e

package e2e_test

import (
	"log"
	"os"

	. "github.com/onsi/gomega"

	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

// expectCapabilities checks that a process runs with the capabilities that env lists and no
// other, when the test restricts them: the restriction is live, and the e2e that passes under it
// shows that the list is enough.
func expectCapabilities(pid int, env, what string) {
	list := os.Getenv(env)
	if list == "" {
		return
	}

	mask, err := u.CapabilityMask(list)
	Expect(err).NotTo(HaveOccurred())

	// setpriv drops the capabilities, then execs the process: the check waits for that.
	var effective, bounding uint64

	Eventually(func(g Gomega) {
		effective, bounding, err = u.Capabilities(pid)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(bounding).To(Equal(mask), "the bounding set of %s", what)
		g.Expect(effective&^mask).To(BeZero(), "%s has no capability beyond %s", what, list)
	}, "10s", "100ms").Should(Succeed())

	log.Printf("TEST INFO: %s runs with the capabilities %s: effective %#x, bounding %#x", what, list, effective, bounding)
}
