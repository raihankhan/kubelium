// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"reflect"
	"testing"
)

// TestConvertNodeCoversEveryField guards the boundary that has dropped fields
// twice before.
//
// convertNode is a field-by-field copy from trace-ingest's wire shape into this
// package's Node, and it is the second of two such copies on the path (the other
// is cmd/graph-api's adaptNode, which has its own guard). A field added to the
// wire shape and forgotten here dies silently: every layer above looks correct,
// because each one does copy what it knows about.
//
// The check is on FIELD NAMES, matching cmd/graph-api's guard. An earlier
// version compared JSON tags instead and reported a false positive on the first
// run: ingestNode.ClusterNode is tagged `node` and Node.ClusterNode is tagged
// `clusterNode`, so the tags differ while convertNode copies the field
// correctly by name. This copy is Go-to-Go, so the name is what the literal
// uses; the tags matter only to encoding/json, which the boundary has already
// crossed by the time convertNode runs.
//
// The tag is still checked for PRESENCE, because a field with no tag encodes
// under its Go name and trace-ingest's handler would emit a different key than
// this package expects to read.
func TestConvertNodeCoversEveryField(t *testing.T) {
	src := reflect.TypeOf(ingestNode{})
	dst := reflect.TypeOf(Node{})

	for i := 0; i < src.NumField(); i++ {
		f := src.Field(i)
		if f.Tag.Get("json") == "" {
			t.Errorf("ingestNode.%s has no json tag; it would encode under its Go "+
				"name and this package would not find it", f.Name)
		}
		if _, ok := dst.FieldByName(f.Name); !ok {
			t.Errorf("ingestNode.%s has no counterpart on Node; "+
				"convertNode would silently drop it", f.Name)
		}
	}
}

// TestConvertNodeCarriesLabelsAndContainers is the concrete case, spelled out.
func TestConvertNodeCarriesLabelsAndContainers(t *testing.T) {
	got := convertNode(ingestNode{
		Key:       "pod:uid-a",
		Kind:      "pod",
		Namespace: "prod",
		Name:      "web-7b9c8d4f5-aaaaa",
		PodUID:    "uid-a",
		Labels:    map[string]string{"app": "web"},
		Containers: []Container{
			{Name: "nginx", Image: "nginx:1.27", Running: true},
		},
	})

	if got.Labels["app"] != "web" {
		t.Fatalf("labels dropped: %v", got.Labels)
	}
	if len(got.Containers) != 1 || got.Containers[0].Image != "nginx:1.27" {
		t.Fatalf("containers dropped: %v", got.Containers)
	}
}

// TestNodeHasNoFieldWithoutAnIngestSource is the REVERSE of the guard above, and
// the one that matters.
//
// The forward guard iterates ingestNode's fields and checks Node has each, so it
// can only catch a field that exists on the wire shape and was forgotten in the
// copy. It is blind in the other direction, and that is precisely the bug it was
// written next to: Node.Deleted had existed for a long time, the aggregation
// narrowed it correctly for a group, the adapter copied it, the UI dimmed it —
// and NO source field carried it. Every consumer was right and the value never
// arrived, which is why a pod my own rollout had replaced reported
// deleted=false on a live cluster.
//
// Checking Node's fields against ingestNode makes that shape of omission fail at
// build time rather than in production.
func TestNodeHasNoFieldWithoutAnIngestSource(t *testing.T) {
	src := reflect.TypeOf(ingestNode{})
	dst := reflect.TypeOf(Node{})

	// Fields Node legitimately has that trace-ingest does not send, because the
	// graph layer computes them rather than receiving them.
	computed := map[string]bool{
		// The node's kind is re-derived from the rollup key, so a pod group is
		// not reported as a pod.
		"Kind": true,
		// The label is re-derived per level: a namespace node is labelled with
		// the namespace, not with whichever pod created it.
		"Label": true,
	}

	for i := 0; i < dst.NumField(); i++ {
		f := dst.Field(i)
		if computed[f.Name] {
			continue
		}
		if _, ok := src.FieldByName(f.Name); !ok {
			t.Errorf("Node.%s has no counterpart on ingestNode; nothing can ever "+
				"set it, so it is dead in every view", f.Name)
		}
	}
}
