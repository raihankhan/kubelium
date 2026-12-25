// SPDX-License-Identifier: Apache-2.0

// Package config defines the sensor's runtime configuration.
//
// Validation runs BEFORE any BPF program is attached, so a misconfigured
// sensor fails fast with a clear message instead of attaching a partial set of
// programs and reporting itself healthy (PLAN.md §15, §16).
package config

import (
	"errors"
	"fmt"
	"os"
	"time"

	"sigs.k8s.io/yaml"
)

// Duration wraps time.Duration so it can be expressed in YAML as a string
// ("5s", "60s") rather than a bare integer.
type Duration time.Duration

// UnmarshalJSON accepts a duration string such as "5s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := yaml.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"5s\": %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalJSON renders the duration back to its string form.
func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Duration(d).String() + `"`), nil
}

// Duration returns the underlying time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// Config is the full sensor configuration.
type Config struct {
	Agent      AgentConfig      `json:"agent"`
	EBPF       EBPFConfig       `json:"ebpf"`
	Process    ProcessConfig    `json:"process"`
	Container  ContainerConfig  `json:"container"`
	Kubernetes KubernetesConfig `json:"kubernetes"`
	Flow       FlowConfig       `json:"flow"`
	Export     ExportConfig     `json:"export"`
	Buffer     BufferConfig     `json:"buffer"`
	Runtime    RuntimeConfig    `json:"runtime"`
	Logging    LoggingConfig    `json:"logging"`
	Paths      PathsConfig      `json:"paths"`
}

// AgentConfig identifies the node and cluster the sensor is running on.
type AgentConfig struct {
	NodeName  string `json:"nodeName"`
	ClusterID string `json:"clusterID"`
	HostID    string `json:"hostID"`
}

// EBPFConfig selects which kernel observation features are enabled.
type EBPFConfig struct {
	Enabled bool `json:"enabled"`

	TCP TCPConfig `json:"tcp"`
	UDP UDPConfig `json:"udp"`
	DNS DNSConfig `json:"dns"`
}

// TCPConfig controls TCP observation.
type TCPConfig struct {
	Connect   bool `json:"connect"`
	Accept    bool `json:"accept"`
	Lifecycle bool `json:"lifecycle"`
}

// UDPConfig controls UDP observation.
type UDPConfig struct {
	Enabled bool `json:"enabled"`
}

// DNSConfig controls DNS observation.
type DNSConfig struct {
	Enabled bool `json:"enabled"`
}

// ProcessConfig controls process identity resolution.
type ProcessConfig struct {
	Enabled    bool `json:"enabled"`
	Executable bool `json:"executable"`
	Systemd    bool `json:"systemd"`
	// Arguments is intentionally false by default: process arguments are not
	// collected (PLAN.md §8.2, §24).
	Arguments bool `json:"arguments"`
}

// ContainerConfig controls container identity resolution.
//
// There is deliberately no runtime socket option: container identity is derived
// from cgroup v2 metadata and enriched from the Pod's containerStatuses in the
// node-scoped informer, which needs no containerd client and no extra
// privilege. See docs/IMPLEMENTATION_PLAN.md §5.2.
type ContainerConfig struct {
	Enabled bool   `json:"enabled"`
	Runtime string `json:"runtime"`
}

// KubernetesConfig controls Kubernetes metadata collection.
type KubernetesConfig struct {
	Enabled bool `json:"enabled"`
	// NodeScoped must remain true: a full-cluster Pod watch per node would put
	// one watch per node on the API server (PLAN.md §10.1).
	NodeScoped bool `json:"nodeScoped"`
	// Kubeconfig is empty in-cluster (service account is used) and may be set
	// for local development.
	Kubeconfig string `json:"kubeconfig"`
}

// FlowConfig bounds the in-memory flow table.
type FlowConfig struct {
	AggregationWindow Duration `json:"aggregationWindow"`
	IdleTimeout       Duration `json:"idleTimeout"`
	MaximumEntries    int      `json:"maximumEntries"`
}

// PushConfig configures the HTTP push exporter.
type PushConfig struct {
	// Endpoint is the full URL batches are POSTed to.
	Endpoint string `json:"endpoint"`

	// QueueBytes bounds the in-memory queue. Zero selects 32 MiB.
	//
	// The sensor runs with readOnlyRootFilesystem, so there is no disk spool to
	// spill to: when the queue is full the OLDEST records are dropped and
	// counted. A longer outage cannot be absorbed at any size.
	QueueBytes int `json:"queueBytes"`

	// FlushInterval seals a partially filled batch so a quiet node still ships.
	// Zero selects 1s.
	FlushInterval Duration `json:"flushInterval"`

	// RequestTimeout bounds one delivery attempt. Zero selects 10s.
	RequestTimeout Duration `json:"requestTimeout"`

	// TLS paths for mTLS. An empty CA uses the system roots.
	TLSCertFile string `json:"tlsCertFile"`
	TLSKeyFile  string `json:"tlsKeyFile"`
	TLSCAFile   string `json:"tlsCAFile"`
}

// ExportConfig selects the output mode.
type ExportConfig struct {
	// Mode is where records go.
	//
	//   stdout  - write JSONL to stdout (the historical default)
	//   jsonl   - alias for stdout, kept for compatibility
	//   none    - discard records entirely
	//   push    - POST NDJSON batches to Push.Endpoint
	//
	// This field was validated but never branched on for the sensor's whole
	// life: `none` still wrote to stdout, which is a silent lie to an operator
	// who believed they had disabled export.
	Mode   string `json:"mode"`   // stdout | jsonl | none | push
	Format string `json:"format"` // jsonl

	// Push configures the HTTP push exporter, required when Mode is "push".
	Push PushConfig `json:"push"`

	// RawObservations enables the per-event raw observation stream.
	//
	// It defaults to FALSE. A TCP connection produces roughly eleven kernel
	// observations, and exporting a record for each one multiplies the sensor's
	// cost by an order of magnitude for information the flow record already
	// summarises (docs/IMPLEMENTATION_PLAN.md §2.4).
	//
	// This covers TCP observations only. UDP and DNS have no flow-record path,
	// so their per-event records are always exported regardless of this flag;
	// disabling them would silently stop observing UDP and DNS entirely.
	//
	// Enable it for kernel-level debugging, when the individual state
	// transitions matter more than the aggregate.
	RawObservations bool `json:"rawObservations"`
}

// BufferConfig bounds the on-disk spool.
type BufferConfig struct {
	MaximumMemoryMB int `json:"maximumMemoryMB"`
	MaximumDiskMB   int `json:"maximumDiskMB"`
}

// RuntimeConfig bounds the Go runtime.
type RuntimeConfig struct {
	// MemoryLimitMB is the soft ceiling handed to the Go runtime as
	// GOMEMLIMIT. Zero leaves the runtime default, which makes the process's
	// footprint a function of GC timing rather than an explicit bound.
	//
	// GOMEMLIMIT is a SOFT limit: it makes the collector work harder as the
	// heap approaches it, but the runtime will exceed it rather than fail. The
	// container memory limit remains the hard bound and the OOM killer the
	// backstop. Setting this to roughly 80% of the container limit leaves the
	// runtime room to stay under the cgroup ceiling instead of being killed.
	MemoryLimitMB int `json:"memoryLimitMB"`
}

// LoggingConfig controls the zerolog logger.
type LoggingConfig struct {
	Level  string `json:"level"`  // debug | info | warn | error
	Format string `json:"format"` // json | console
}

// PathsConfig holds the host mount points the sensor reads.
//
// These are read-only mounts in the DaemonSet. Procfs must be the HOST procfs
// because eBPF reports init-namespace PIDs; see docs/IMPLEMENTATION_PLAN.md
// §2.11.
type PathsConfig struct {
	ProcFS   string `json:"procfs"`
	CgroupFS string `json:"cgroupfs"`
	BTF      string `json:"btf"`
	Socket   string `json:"socket"`
}

// Default returns a configuration with safe, benchmarked defaults.
//
// Note that every collect_* flag that maps to a kernel program defaults to
// true: the kernel side gates on an explicitly written config record, so a
// zero-valued config would otherwise disable collection silently. See the
// gating note in bpf/maps.h.
func Default() Config {
	return Config{
		Agent: AgentConfig{},
		EBPF: EBPFConfig{
			Enabled: true,
			TCP:     TCPConfig{Connect: true, Accept: true, Lifecycle: true},
			UDP:     UDPConfig{Enabled: true},
			DNS:     DNSConfig{Enabled: true},
		},
		Process: ProcessConfig{Enabled: true, Executable: true, Systemd: true, Arguments: false},
		Container: ContainerConfig{
			Enabled: true,
			Runtime: "containerd",
		},
		Kubernetes: KubernetesConfig{Enabled: true, NodeScoped: true},
		Flow: FlowConfig{
			AggregationWindow: Duration(5 * time.Second),
			IdleTimeout:       Duration(60 * time.Second),
			MaximumEntries:    100000,
		},
		Export: ExportConfig{Mode: "stdout", Format: "jsonl", RawObservations: false},
		Buffer: BufferConfig{MaximumMemoryMB: 64, MaximumDiskMB: 256},
		// 200MB against a 256Mi container limit: enough headroom that the
		// collector is not thrashing at steady state, low enough that a growth
		// regression surfaces as GC pressure rather than an OOM kill.
		Runtime: RuntimeConfig{MemoryLimitMB: 200},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Paths: PathsConfig{
			ProcFS:   "/host/proc",
			CgroupFS: "/sys/fs/cgroup",
			BTF:      "/sys/kernel/btf/vmlinux",
			Socket:   "/var/run/kubelium/kubelium.sock",
		},
	}
}

// Load reads a YAML configuration file on top of the defaults.
//
// An empty path yields the defaults, which is what the container image uses
// when no ConfigMap is mounted.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}

	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}

	return cfg, nil
}

// Validate checks the configuration for internal consistency.
//
// This runs before any BPF attachment so that an invalid configuration cannot
// result in a partially attached, falsely healthy sensor.
func (c *Config) Validate() error {
	if !c.EBPF.Enabled {
		return errors.New("ebpf.enabled is false: the sensor has nothing to do")
	}

	if c.Flow.MaximumEntries <= 0 {
		return fmt.Errorf("flow.maximumEntries must be positive, got %d", c.Flow.MaximumEntries)
	}

	if c.Flow.AggregationWindow.Duration() <= 0 {
		return errors.New("flow.aggregationWindow must be positive")
	}

	if c.Flow.IdleTimeout.Duration() <= 0 {
		return errors.New("flow.idleTimeout must be positive")
	}

	if c.Flow.IdleTimeout.Duration() < c.Flow.AggregationWindow.Duration() {
		return errors.New("flow.idleTimeout must be >= flow.aggregationWindow")
	}

	if c.Buffer.MaximumMemoryMB <= 0 {
		return fmt.Errorf("buffer.maximumMemoryMB must be positive, got %d", c.Buffer.MaximumMemoryMB)
	}

	if c.Runtime.MemoryLimitMB < 0 {
		return fmt.Errorf("runtime.memoryLimitMB must not be negative, got %d", c.Runtime.MemoryLimitMB)
	}

	if c.Export.Mode == "push" && c.Export.Push.Endpoint == "" {
		return fmt.Errorf("export.push.endpoint is required when export.mode is %q", "push")
	}

	switch c.Export.Mode {
	case "stdout", "jsonl", "none", "push":
	default:
		return fmt.Errorf("export.mode must be one of stdout|jsonl|none|push, got %q", c.Export.Mode)
	}

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be one of debug|info|warn|error, got %q", c.Logging.Level)
	}

	switch c.Logging.Format {
	case "json", "console":
	default:
		return fmt.Errorf("logging.format must be one of json|console, got %q", c.Logging.Format)
	}

	if c.Process.Arguments {
		// Deliberately rejected rather than silently ignored: process
		// arguments are out of scope for this sensor (PLAN.md §8.2, §24), and
		// a config that asks for them should fail loudly rather than appear to
		// have been honoured.
		return errors.New("process.arguments is not supported: process arguments are never collected")
	}

	if c.Kubernetes.Enabled && !c.Kubernetes.NodeScoped {
		return errors.New("kubernetes.nodeScoped must be true: a per-node full-cluster Pod watch is not permitted")
	}

	if c.Paths.ProcFS == "" {
		return errors.New("paths.procfs must be set")
	}

	if c.Paths.CgroupFS == "" {
		return errors.New("paths.cgroupfs must be set")
	}

	return nil
}
