// SPDX-License-Identifier: Apache-2.0

package exporter

import "github.com/rs/zerolog"

// Discard counts records and throws them away.
//
// It exists so export.mode "none" can be honoured truthfully. The mode was
// validated for the sensor's whole life but never branched on, so `none` still
// wrote every record to stdout — a silent lie to an operator who believed they
// had disabled export.
type Discard struct {
	written uint64
	log     zerolog.Logger
}

// NewDiscard returns an exporter that counts and drops records.
func NewDiscard(log zerolog.Logger) *Discard {
	return &Discard{log: log}
}

// Write counts the record and discards it.
func (d *Discard) Write(Record) error {
	d.written++
	return nil
}

// Flush is a no-op: there is nothing buffered.
func (d *Discard) Flush() error { return nil }

// Close is a no-op.
func (d *Discard) Close() error { return nil }

// Stats reports how many records were discarded.
func (d *Discard) Stats() Stats {
	return Stats{Written: d.written}
}
