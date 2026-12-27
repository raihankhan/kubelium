// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"

	"github.com/raihankhan/kubelium/internal/graph"
	"github.com/raihankhan/kubelium/internal/graph/graphql"
)

// sourceAdapter bridges graph.Source to the graphql.TopologySource interface.
//
// The two packages deliberately do not share types: the generated models are the
// schema's contract and the aggregation is an implementation detail, so this
// adapter is the single place the two vocabularies meet.
type sourceAdapter struct {
	src *graph.Source
}

func newSourceAdapter(src *graph.Source) *sourceAdapter {
	return &sourceAdapter{src: src}
}

func (a *sourceAdapter) Fetch(ctx context.Context) (graphql.TopologyInput, error) {
	in, err := a.src.Fetch(ctx)
	if err != nil {
		return graphql.TopologyInput{}, err
	}

	out := graphql.TopologyInput{
		IdentitySynced: in.IdentitySynced,
		Sensors:        in.Sensors,
		DroppedEdges:   in.DroppedEdges,
		LastIngest:     in.LastIngest,
		Now:            in.Now,
	}

	for _, e := range in.Edges {
		out.Edges = append(out.Edges, graphql.TopologyInputEdge{
			SrcNode:          adaptNode(e.SrcNode),
			DstNode:          adaptNode(e.DstNode),
			Protocol:         e.Protocol,
			PortClass:        e.PortClass,
			Connections:      e.Connections,
			NewFlows:         e.NewFlows,
			ClosedFlows:      e.ClosedFlows,
			Truncated:        e.Truncated,
			Errors:           e.Errors,
			Inbound:          e.Inbound,
			Outbound:         e.Outbound,
			UnknownDirection: e.UnknownDirection,
			LastSeen:         e.LastSeen,
			Processes:        e.Processes,
		})
	}

	return out, nil
}

// adaptNode maps one graph node to the schema's node.
//
// A single function, not an inline literal on each end of the edge.
//
// The two copies this replaces had to be kept in step by hand, and the workload
// fields were missing from both: ingest resolved them, the graph carried them,
// and they died here -- so the workload view stayed identical to the pod view
// no matter how much was fixed upstream. Field-by-field copying across a
// boundary is exactly where this class of omission hides, because every
// individual layer looks correct.
func adaptNode(n graph.Node) graphql.TopologyNode {
	return graphql.TopologyNode{
		Key:          n.Key,
		Kind:         string(n.Kind),
		Label:        n.Label,
		Namespace:    n.Namespace,
		Name:         n.Name,
		PodUID:       n.PodUID,
		ClusterNode:  n.ClusterNode,
		WorkloadKind: n.WorkloadKind,
		WorkloadName: n.WorkloadName,
		Geo:          n.Geo,
		Processes:    n.Processes,
		Labels:       n.Labels,
		Containers:   n.Containers,
		Deleted:      n.Deleted,
	}
}

func (a *sourceAdapter) Series(ctx context.Context, edgeID string) ([]graphql.SourceSeriesPoint, error) {
	pts, err := a.src.Series(ctx, edgeID)
	if err != nil {
		return nil, err
	}

	out := make([]graphql.SourceSeriesPoint, 0, len(pts))
	for _, p := range pts {
		out = append(out, graphql.SourceSeriesPoint{
			At:          p.At,
			Connections: p.Connections,
			NewFlows:    p.NewFlows,
		})
	}
	return out, nil
}
