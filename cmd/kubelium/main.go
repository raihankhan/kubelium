// SPDX-License-Identifier: Apache-2.0

// Command kubelium is the KUBELIUM node sensor.
package main

import (
	"fmt"
	"os"

	"github.com/rs/zerolog"
)

func main() {
	if err := Execute(); err != nil {
		// The logger may not be configured yet, so write a plain diagnostic.
		fmt.Fprintf(os.Stderr, "kubelium: %v\n", err)
		os.Exit(1)
	}
}

// newLogger builds the zerolog logger from configuration.
//
// The sensor logs to stderr so that stdout carries only JSONL event records:
// a consumer can pipe stdout into a parser without filtering log lines.
func newLogger(level, format string) zerolog.Logger {
	lvl, err := zerolog.ParseLevel(level)
	if err != nil {
		lvl = zerolog.InfoLevel
	}

	if format == "console" {
		return zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: "15:04:05"}).
			Level(lvl).
			With().
			Timestamp().
			Logger()
	}

	return zerolog.New(os.Stderr).
		Level(lvl).
		With().
		Timestamp().
		Logger()
}
