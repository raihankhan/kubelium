// SPDX-License-Identifier: Apache-2.0

package graphql

import (
	"context"
	"testing"
)

// stubSource is the smallest TopologySource that answers Fetch.
type stubSource struct{ in TopologyInput }

func (s *stubSource) Fetch(context.Context) (TopologyInput, error) { return s.in, nil }
func (s *stubSource) Series(context.Context, string) ([]SourceSeriesPoint, error) {
	return nil, nil
}

// TestNamespacesAreUnscoped is the regression for the collapsing dropdown: the
// answer must include every namespace in the window, not just the ones a scoped
// view happens to contain.
func TestNamespacesAreUnscoped(t *testing.T) {
	r := &Resolver{Source: &stubSource{in: TopologyInput{Edges: []TopologyInputEdge{
		{SrcNode: TopologyNode{Namespace: "vault"}, DstNode: TopologyNode{Namespace: "temporal"}},
		{SrcNode: TopologyNode{Namespace: "kubelium"}, DstNode: TopologyNode{}},
		// A namespace that only ever appears as a DESTINATION must still be
		// offered, or a reader could not scope to it at all.
		{SrcNode: TopologyNode{}, DstNode: TopologyNode{Namespace: "kube-system"}},
	}}}}

	got, err := (&queryResolver{r}).Namespaces(context.Background())
	if err != nil {
		t.Fatalf("namespaces: %v", err)
	}

	want := []string{"kube-system", "kubelium", "temporal", "vault"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v (sorted)", got, want)
		}
	}
}

// TestNamespacesEmptyWhenNoTraffic: a quiet cluster offers no namespaces rather
// than an empty string or a panic.
func TestNamespacesEmptyWhenNoTraffic(t *testing.T) {
	r := &Resolver{Source: &stubSource{}}

	got, err := (&queryResolver{r}).Namespaces(context.Background())
	if err != nil {
		t.Fatalf("namespaces: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %v, want empty", got)
	}
}
