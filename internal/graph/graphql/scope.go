// SPDX-License-Identifier: Apache-2.0

package graphql

// ScopeCluster is the scope that means "the whole cluster".
//
// Every other scope names a namespace. The two are deliberately distinct
// strings: a namespace literally called "*" is not representable, which is
// cheaper than the ambiguity of a sentinel that could collide with real data.
const ScopeCluster = "*"

// FilterNamespace narrows a view to traffic involving one namespace.
//
// An edge is kept when EITHER endpoint belongs to the namespace, and both of its
// endpoints are kept with it. That is what makes the view useful for egress
// hunting: scoping to `prod` must still show the external endpoints `prod`
// talks to, because those are the thing being hunted. Keeping only the
// namespace's own nodes would answer "who does prod talk to" with an empty
// right-hand side.
//
// It is a presentation filter over an already-aggregated view, so it never
// changes a count: the numbers on a kept edge are the same numbers the
// cluster-wide view shows for that edge.
func FilterNamespace(t *Topology, namespace string) *Topology {
	if t == nil || namespace == "" || namespace == ScopeCluster {
		return t
	}

	byKey := make(map[string]Node, len(t.Nodes))
	for _, n := range t.Nodes {
		byKey[n.Key] = n
	}

	kept := make([]Edge, 0, len(t.Edges))
	involved := make(map[string]struct{}, len(t.Nodes))

	for _, e := range t.Edges {
		src, srcOK := byKey[e.Src]
		dst, dstOK := byKey[e.Dst]
		if !srcOK || !dstOK {
			// An edge whose endpoint is missing from the node list cannot be
			// classified, so it cannot be shown to belong to this namespace.
			continue
		}
		if !touches(src, namespace) && !touches(dst, namespace) {
			continue
		}

		kept = append(kept, e)
		involved[e.Src] = struct{}{}
		involved[e.Dst] = struct{}{}
	}

	nodes := make([]Node, 0, len(involved))
	// Iterating t.Nodes rather than the map keeps the order the aggregation
	// produced, so a scoped view is a subsequence of the cluster view and two
	// renders of the same data agree.
	for _, n := range t.Nodes {
		if _, ok := involved[n.Key]; ok {
			nodes = append(nodes, n)
		}
	}

	out := *t
	out.Nodes = nodes
	out.Edges = kept
	// Degradations are carried through unchanged. A scoped view of a degraded
	// cluster is still a degraded view, and dropping the list here would be the
	// one place a partial picture could look complete.
	return &out
}

// touches reports whether a node belongs to a namespace.
//
// An endpoint with no namespace -- an external address, a host unit, an
// unattributed source -- never touches one. That is why an edge is kept on the
// STRENGTH of the other endpoint: the external side of an egress edge is the
// interesting half, and it can never qualify on its own.
func touches(n Node, namespace string) bool {
	return n.Namespace != nil && *n.Namespace == namespace
}
