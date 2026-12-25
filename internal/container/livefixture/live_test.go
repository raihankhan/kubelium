package liveverify

import (
	"bufio"
	"fmt"
	"os"
	"testing"

	"github.com/raihankhan/kubelium/internal/container"
)

// TestAgainstLiveNodeCgroups parses every cgroup path captured from a real kind
// node and asserts the classification is correct.
//
// real_cgroups.txt is a VERIFIED CAPTURE, not a synthetic fixture: it was read
// from /proc/<pid>/cgroup across every process on a running 3-node kind cluster
// (linuxkit 6.12, containerd 2.3.1, systemd cgroup driver). It is the
// regression guard against a parser that only works on the textbook
// `kubepods.slice/` layout: this node actually uses the
// `kubelet.slice/kubelet-kubepods.slice/...` form.
func TestAgainstLiveNodeCgroups(t *testing.T) {
	f, err := os.Open("real_cgroups.txt")
	if err != nil {
		t.Skip("no captured cgroups")
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	var containers, hosts int

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		id := container.ParseCgroupPath(line)

		switch {
		case id.IsContainer:
			containers++
			if len(id.ContainerID) != 64 {
				t.Errorf("container ID must be 64 hex: %q from %s", id.ContainerID, line)
			}
			if id.PodUID != "" && len(id.PodUID) != 36 {
				t.Errorf("pod UID must be 36 chars dashed: %q from %s", id.PodUID, line)
			}
			fmt.Printf("  CONTAINER pod=%-36s cid=%s qos=%-10s rt=%s\n",
				id.PodUID, id.ContainerID[:12], id.QoS, id.Runtime)
		default:
			hosts++
			if id.ContainerID != "" {
				t.Errorf("host process must not yield a container ID: %q from %s", id.ContainerID, line)
			}
			fmt.Printf("  HOST      unit=%s\n", id.SystemdUnit)
		}
	}

	fmt.Printf("\nlive: %d containers, %d host paths\n", containers, hosts)
	if containers == 0 {
		t.Error("expected at least one container on a running kind node")
	}
}
