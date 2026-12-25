package agent

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestAddCounterDelta covers the delta arithmetic that was previously a
// hardcoded Add(0), which left every loss metric permanently at zero.
func TestAddCounterDelta(t *testing.T) {
	a := &Agent{}

	var got []float64
	add := func(d float64) { got = append(got, d) }

	// First report: baseline is 0, so the whole cumulative value is a delta.
	a.addCounterDelta(&a.lastRecordsLost, 10, add)
	assert.Equal(t, []float64{10}, got, "first report must emit the full value")

	// Unchanged source: no delta.
	a.addCounterDelta(&a.lastRecordsLost, 10, add)
	assert.Equal(t, []float64{10}, got, "an unchanged counter must not advance")

	// Incremented: only the delta.
	a.addCounterDelta(&a.lastRecordsLost, 13, add)
	assert.Equal(t, []float64{10, 3}, got, "must emit only the delta, not the total")

	// Counter reset: emitting a negative delta would be invalid, so re-baseline.
	a.addCounterDelta(&a.lastRecordsLost, 2, add)
	assert.Equal(t, []float64{10, 3}, got, "a reset must not emit a negative delta")
	assert.Equal(t, uint64(2), a.lastRecordsLost, "baseline must be re-established")

	// After a reset, the next increment is measured from the new baseline.
	a.addCounterDelta(&a.lastRecordsLost, 5, add)
	assert.Equal(t, []float64{10, 3, 3}, got)
}
