// SPDX-License-Identifier: Apache-2.0

package main

import (
	"reflect"
	"testing"

	"github.com/raihankhan/kubelium/internal/graph"
	"github.com/raihankhan/kubelium/internal/graph/graphql"
)

// TestAdaptNodeCoversEveryField guards the boundary that dropped the workload
// fields.
//
// adaptNode is a field-by-field copy between two packages that deliberately do
// not share types, which makes it the natural place for a field to be added on
// one side and forgotten on the other. That is not hypothetical: the workload
// fields were resolved by ingest and carried by the graph, then died here, so
// the workload view stayed identical to the pod view no matter what was fixed
// upstream. Every individual layer looked correct.
//
// A reflection check rather than a literal: a literal would have to be updated
// in the same commit that adds the field, which is exactly the step that gets
// skipped.
func TestAdaptNodeCoversEveryField(t *testing.T) {
	src := reflect.TypeOf(graph.Node{})
	dst := reflect.TypeOf(graphql.TopologyNode{})

	for i := 0; i < src.NumField(); i++ {
		name := src.Field(i).Name
		if _, ok := dst.FieldByName(name); !ok {
			t.Errorf("graph.Node.%s has no counterpart on graphql.TopologyNode; "+
				"adaptNode would silently drop it", name)
		}
	}
}

// TestAdaptNodeCarriesWorkload is the concrete case, spelled out.
func TestAdaptNodeCarriesWorkload(t *testing.T) {
	got := adaptNode(graph.Node{
		Key:          "pod:uid-a",
		Kind:         graph.KindPod,
		Label:        "web-7b9c8d4f5-aaaaa",
		Namespace:    "prod",
		Name:         "web-7b9c8d4f5-aaaaa",
		PodUID:       "uid-a",
		ClusterNode:  "node-1",
		WorkloadKind: "Deployment",
		WorkloadName: "web",
	})

	if got.WorkloadKind != "Deployment" || got.WorkloadName != "web" {
		t.Fatalf("workload dropped: kind=%q name=%q", got.WorkloadKind, got.WorkloadName)
	}
}
