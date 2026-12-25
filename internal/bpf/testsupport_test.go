// SPDX-License-Identifier: Apache-2.0

package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/bpf/gen"
)

// loadSpecForTest returns the embedded collection spec for the running
// architecture.
//
// This does not load anything into the kernel, so it works on any platform
// where the package builds — which is what lets the ABI and map-geometry tests
// run without privileges.
func loadSpecForTest(t *testing.T) (*ebpf.CollectionSpec, error) {
	t.Helper()

	spec, err := gen.LoadKubelium()
	require.NoError(t, err, "embedded object must load")
	require.NotNil(t, spec)

	return spec, nil
}
