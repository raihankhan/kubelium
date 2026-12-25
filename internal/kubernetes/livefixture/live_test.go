// SPDX-License-Identifier: Apache-2.0

// Package livefixture verifies the container and Kubernetes resolution chain
// against a VERIFIED CAPTURE from a running 3-node kind cluster.
//
// The chain exercised is the one the sensor actually uses:
//
//	cgroup v2 path -> container ID -> Pod status -> Pod identity
//
// Both captures are real, not synthetic: real_cgroups.txt was read from
// /proc/<pid>/cgroup across every process on the node, and realpods.json is a
// `kubectl get pods -A -o json` dump.
package livefixture

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/raihankhan/kubelium/internal/container"
	"github.com/raihankhan/kubelium/internal/kubernetes"
)

type podList struct {
	Items []struct {
		Metadata struct {
			Name            string `json:"name"`
			Namespace       string `json:"namespace"`
			UID             string `json:"uid"`
			OwnerReferences []struct {
				Kind       string `json:"kind"`
				Name       string `json:"name"`
				Controller *bool  `json:"controller"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Spec struct {
			NodeName string `json:"nodeName"`
		} `json:"spec"`
		Status struct {
			PodIP             string `json:"podIP"`
			ContainerStatuses []struct {
				Name        string `json:"name"`
				ContainerID string `json:"containerID"`
				Image       string `json:"image"`
				ImageID     string `json:"imageID"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

// TestCgroupToPodJoin verifies that a container ID parsed from a real cgroup
// path resolves to the correct Pod in a real API dump.
//
// This is the join that removes the need for a containerd client: the cgroup
// yields the container ID, and the Pod status maps it to a name and image.
//
// IMPORTANT — POD SANDBOXES. Every Pod has TWO cgroups but only ONE entry in
// containerStatuses: containerd also creates a pause/sandbox container, which
// the API never reports. Verified against this cluster: 7 of 14 container
// cgroups are sandboxes (confirmed via `crictl pods`, where the same IDs appear
// as sandbox IDs). A sandbox is a real cgroup, so it must resolve to its Pod by
// the Pod UID parsed from the cgroup path — not be silently dropped.
func TestCgroupToPodJoin(t *testing.T) {
	raw, err := os.ReadFile("realpods.json")
	if err != nil {
		t.Skip("no captured pods")
	}

	var pl podList
	if err := json.Unmarshal(raw, &pl); err != nil {
		t.Fatalf("parse pods: %v", err)
	}

	cache := kubernetes.NewCache(kubernetes.CacheOptions{})

	for _, p := range pl.Items {
		info := kubernetes.PodInfo{
			UID:       p.Metadata.UID,
			Name:      p.Metadata.Name,
			Namespace: p.Metadata.Namespace,
			NodeName:  p.Spec.NodeName,
			PodIP:     p.Status.PodIP,
		}
		for _, o := range p.Metadata.OwnerReferences {
			ctrl := o.Controller != nil && *o.Controller
			info.Owners = append(info.Owners, kubernetes.OwnerRef{
				Kind: o.Kind, Name: o.Name, Controller: ctrl,
			})
		}
		for _, cs := range p.Status.ContainerStatuses {
			info.Containers = append(info.Containers, kubernetes.ContainerStatus{
				ID: cs.ContainerID, Name: cs.Name, Image: cs.Image, ImageID: cs.ImageID,
			})
		}
		cache.UpsertPod(info)
	}

	cgRaw, err := os.ReadFile("real_cgroups.txt")
	if err != nil {
		t.Skip("no captured cgroups")
	}

	byContainer, byPodUID, unresolved := 0, 0, 0

	for _, line := range strings.Split(string(cgRaw), "\n") {
		if line == "" {
			continue
		}

		id := container.ParseCgroupPath(line)
		if !id.IsContainer {
			continue
		}

		// Preferred: join on the container ID, which yields name and image.
		pod, err := cache.ResolveByContainerID(id.ContainerID)
		if err == nil {
			byContainer++

			// The cgroup-derived Pod UID must match the Pod status's UID, which
			// is what proves the systemd underscore normalisation is correct.
			if id.PodUID != "" && id.PodUID != pod.UID {
				t.Errorf("POD UID MISMATCH: cgroup=%s api=%s", id.PodUID, pod.UID)
			}

			t.Logf("BY-CONTAINER cid=%s -> %s/%s (owner=%s)",
				id.ContainerID[:12], pod.Namespace, pod.Name, ownerOf(pod))
			continue
		}

		// Fallback for a pod SANDBOX: the container ID is not in
		// containerStatuses, but the Pod UID is present in the cgroup path.
		if id.PodUID != "" {
			pod, podErr := cache.ResolveByPodUID(id.PodUID)
			if podErr == nil {
				byPodUID++
				t.Logf("BY-POD-UID   cid=%s -> %s/%s (sandbox; not in containerStatuses)",
					id.ContainerID[:12], pod.Namespace, pod.Name)
				continue
			}
		}

		unresolved++
		t.Errorf("UNRESOLVED cid=%s podUID=%s: neither container ID nor Pod UID resolved",
			id.ContainerID[:12], id.PodUID)
	}

	total := byContainer + byPodUID
	t.Logf("\nresolved %d of %d container cgroups (by container ID: %d, by Pod UID/sandbox: %d)",
		total, total+unresolved, byContainer, byPodUID)

	if unresolved > 0 {
		t.Errorf("%d container cgroups could not be attributed to a Pod", unresolved)
	}
	if byContainer == 0 {
		t.Error("expected at least one container to join by container ID")
	}
	if byPodUID == 0 {
		t.Error("expected at least one sandbox to resolve by Pod UID")
	}
}

func ownerOf(p *kubernetes.PodInfo) string {
	for _, o := range p.Owners {
		if o.Controller {
			return o.Kind + "/" + o.Name
		}
	}
	return "none"
}
