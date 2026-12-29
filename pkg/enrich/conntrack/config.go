package conntrack

import (
	"bytes"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type CounterMode string

const (
	CounterModeCumulative CounterMode = "cumulative"
	CounterModeDelta      CounterMode = "delta"
)

type CumulativeNonSynMode string

const (
	CumulativeNonSynModeBaseline CumulativeNonSynMode = "baseline"
	CumulativeNonSynModeCount    CumulativeNonSynMode = "count"
)

type OutputRecordType string

const (
	RecordNewConnection OutputRecordType = "newConnection"
	RecordEndConnection OutputRecordType = "endConnection"
	RecordHeartbeat     OutputRecordType = "heartbeat"
	RecordFlowLog       OutputRecordType = "flowLog"
)

type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

type AddressList []string

func (a *AddressList) UnmarshalYAML(value *yaml.Node) error {
	*a = nil

	switch value.Kind {
	case yaml.SequenceNode:
		for _, item := range value.Content {
			var raw string
			if err := item.Decode(&raw); err != nil {
				return err
			}
			for _, part := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					*a = append(*a, trimmed)
				}
			}
		}
		return nil

	case yaml.ScalarNode:
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				*a = append(*a, trimmed)
			}
		}
		return nil

	default:
		return fmt.Errorf("expected scalar or sequence")
	}
}

type ProtoList []uint32

func (p *ProtoList) UnmarshalYAML(value *yaml.Node) error {
	*p = nil

	switch value.Kind {
	case yaml.SequenceNode:
		for _, item := range value.Content {
			var raw string
			if err := item.Decode(&raw); err != nil {
				return err
			}
			protos, err := parseProtoSpec(raw)
			if err != nil {
				return err
			}
			*p = append(*p, protos...)
		}
		return nil

	case yaml.ScalarNode:
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		protos, err := parseProtoSpec(raw)
		if err != nil {
			return err
		}
		*p = append(*p, protos...)
		return nil

	default:
		return fmt.Errorf("expected scalar or sequence")
	}
}

type FieldGroup struct {
	Name   string   `yaml:"name"`
	Fields []string `yaml:"fields"`
}

type ConnTrackHash struct {
	FieldGroupRefs []string `yaml:"fieldGroupRefs"`
	FieldGroupARef string   `yaml:"fieldGroupARef"`
	FieldGroupBRef string   `yaml:"fieldGroupBRef"`
}

type KeyDefinition struct {
	FieldGroups []FieldGroup  `yaml:"fieldGroups"`
	Hash        ConnTrackHash `yaml:"hash"`
}

type SchedulingGroup struct {
	Name                  string            `yaml:"name"`
	Selector              map[string]string `yaml:"selector"`
	EndConnectionTimeout  Duration          `yaml:"endConnectionTimeout"`
	TerminatingTimeout    Duration          `yaml:"terminatingTimeout"`
	HeartbeatInterval             Duration          `yaml:"heartbeatInterval"`
	IdleHeartbeatInterval         Duration          `yaml:"idleHeartbeatInterval"`
	RefreshIdleHeartbeatTimestamp bool              `yaml:"refreshIdleHeartbeatTimestamp"`
}

type TCPFlagsConfig struct {
	DetectEndConnection bool `yaml:"detectEndConnection"`
	SwapAB              bool `yaml:"swapAB"`
}

type CommunicationRule struct {
	Name             string      `yaml:"name"`
	SamplerAddresses AddressList `yaml:"samplerAddresses"`
	ClientAddresses  AddressList `yaml:"clientAddresses"`
	ServerAddresses  AddressList `yaml:"serverAddresses"`
	ClientPorts      AddressList `yaml:"clientPorts"`
	ServerPorts      AddressList `yaml:"serverPorts"`
	Proto            ProtoList   `yaml:"proto"`

	sourceFile  string
	sourcePath  string
	sourceOrder int

	samplerPrefixes  []netip.Prefix
	clientPrefixes   []netip.Prefix
	serverPrefixes   []netip.Prefix
	clientPortRanges []PortRange
	serverPortRanges []PortRange
	protos           []uint32
	normalizedKey    string
}

type CounterRule struct {
	Name                 string               `yaml:"name"`
	SamplerAddresses     AddressList          `yaml:"samplerAddresses"`
	FlowType             string               `yaml:"flowType"`
	LocalPort            uint16               `yaml:"localPort"`
	CounterMode          CounterMode          `yaml:"counterMode"`
	CumulativeNonSynMode CumulativeNonSynMode `yaml:"cumulativeNonSynMode"`
	ApplySamplingRate    *bool                `yaml:"applySamplingRate"`

	prefixes []netip.Prefix
}

type Config struct {
	Shards                              int                  `yaml:"shards"`
	MaxConnectionsTracked               int                  `yaml:"maxConnectionsTracked"`
	SweepInterval                       Duration             `yaml:"sweepInterval"`
	BypassConntrackUnsupportedProtocols bool                 `yaml:"bypassConntrackUnsupportedProtocols"`
	DefaultCounterMode                  CounterMode          `yaml:"defaultCounterMode"`
	CumulativeNonSynMode                CumulativeNonSynMode `yaml:"cumulativeNonSynMode"`
	ApplySamplingRate                   bool                 `yaml:"applySamplingRate"`
	CountNewFlowsSinceStart             bool                 `yaml:"countNewFlowsSinceStart"`
	StartTimeOffset                     Duration             `yaml:"startTimeOffset"`
	StateFile                           string               `yaml:"stateFile"`
	StateSaveInterval                   Duration             `yaml:"stateSaveInterval"`
	UseIanaPorts                        bool                 `yaml:"useIanaPorts"`
	UsePrivilegedPortFallback           bool                 `yaml:"usePrivilegedPortFallback"`

	CommunicationRulesPath AddressList `yaml:"communicationRulesPath"`

	KeyDefinition     KeyDefinition      `yaml:"keyDefinition"`
	OutputRecordTypes []OutputRecordType `yaml:"outputRecordTypes"`
	TCPFlags          TCPFlagsConfig     `yaml:"tcpFlags"`
	CounterRules      []CounterRule      `yaml:"counterRules"`
	Scheduling        []SchedulingGroup  `yaml:"scheduling"`

	communicationRules *communicationRuleSet
}

func DefaultConfig() Config {
	return Config{
		Shards:                              512,
		SweepInterval:                       Duration{Duration: 5 * time.Second},
		BypassConntrackUnsupportedProtocols: true,
		DefaultCounterMode:                  CounterModeDelta,
		CumulativeNonSynMode:                CumulativeNonSynModeCount,
		CountNewFlowsSinceStart:             true,
		UseIanaPorts:                        true,
		UsePrivilegedPortFallback:           true,

		KeyDefinition: KeyDefinition{
			FieldGroups: []FieldGroup{
				{
					Name:   "common",
					Fields: []string{"SamplerAddress", "Proto"},
				},
				{
					Name:   "src",
					Fields: []string{"SrcAddr", "SrcPort"},
				},
				{
					Name:   "dst",
					Fields: []string{"DstAddr", "DstPort"},
				},
			},
			Hash: ConnTrackHash{
				FieldGroupRefs: []string{"common"},
				FieldGroupARef: "src",
				FieldGroupBRef: "dst",
			},
		},

		OutputRecordTypes: []OutputRecordType{
			RecordHeartbeat,
			RecordEndConnection,
		},

		TCPFlags: TCPFlagsConfig{
			DetectEndConnection: true,
			SwapAB:              true,
		},

		Scheduling: []SchedulingGroup{
			{
				Name:                 "default",
				EndConnectionTimeout: Duration{Duration: 3600 * time.Second},
				TerminatingTimeout:   Duration{Duration: 15 * time.Second},
				HeartbeatInterval:    Duration{Duration: 60 * time.Second},
			},
		},
	}
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read conntrack config %q: %w", path, err)
	}

	cfg := DefaultConfig()

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse conntrack config %q: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func parseIPOrPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)

	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}

	addr = addr.Unmap()

	bits := 32
	if addr.Is6() {
		bits = 128
	}

	return netip.PrefixFrom(addr, bits), nil
}

// parseIPOrPrefixes akzeptiert:
//
//   - einzelne IPs
//   - CIDR-Netze
//   - IP-Bereiche im Format start-end
//
// Ein Bereich wird in möglichst wenige CIDR-Präfixe zerlegt.
func parseIPOrPrefixes(raw string) ([]netip.Prefix, error) {
	s := strings.TrimSpace(raw)

	if !strings.Contains(s, "-") {
		prefix, err := parseIPOrPrefix(s)
		if err != nil {
			return nil, err
		}
		return []netip.Prefix{prefix}, nil
	}

	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid IP range %q", raw)
	}

	start, err := netip.ParseAddr(strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("invalid range start in %q: %w", raw, err)
	}

	end, err := netip.ParseAddr(strings.TrimSpace(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("invalid range end in %q: %w", raw, err)
	}

	start = start.Unmap()
	end = end.Unmap()

	if start.Is4() != end.Is4() {
		return nil, fmt.Errorf("IP range mixes IPv4 and IPv6 addresses")
	}

	startInt := new(big.Int).SetBytes(start.AsSlice())
	endInt := new(big.Int).SetBytes(end.AsSlice())

	if startInt.Cmp(endInt) > 0 {
		return nil, fmt.Errorf("IP range start is greater than range end")
	}

	bits := 128
	if start.Is4() {
		bits = 32
	}

	var prefixes []netip.Prefix

	for startInt.Cmp(endInt) <= 0 {
		alignmentBits := trailingZeroBits(startInt, bits)

		remaining := new(big.Int).Sub(endInt, startInt)
		remaining.Add(remaining, big.NewInt(1))

		maxBlockBits := remaining.BitLen() - 1
		if alignmentBits > maxBlockBits {
			alignmentBits = maxBlockBits
		}

		prefixLength := bits - alignmentBits
		addr := bigIntToAddr(startInt, bits)

		prefixes = append(
			prefixes,
			netip.PrefixFrom(addr, prefixLength).Masked(),
		)

		blockSize := new(big.Int).Lsh(
			big.NewInt(1),
			uint(alignmentBits),
		)
		startInt.Add(startInt, blockSize)
	}

	return prefixes, nil
}

func trailingZeroBits(value *big.Int, bits int) int {
	if value.Sign() == 0 {
		return bits
	}

	for i := 0; i < bits; i++ {
		if value.Bit(i) != 0 {
			return i
		}
	}

	return bits
}

func bigIntToAddr(value *big.Int, bits int) netip.Addr {
	raw := make([]byte, bits/8)
	value.FillBytes(raw)

	if bits == 32 {
		var bytes4 [4]byte
		copy(bytes4[:], raw)
		return netip.AddrFrom4(bytes4)
	}

	var bytes16 [16]byte
	copy(bytes16[:], raw)
	return netip.AddrFrom16(bytes16)
}

func normalizeConfigKey(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "_", ""))
}

func isKnownHashField(field string) bool {
	switch normalizeConfigKey(field) {
	case "sampleraddress",
		"srcaddr",
		"dstaddr",
		"srcport",
		"dstport",
		"proto",
		"etype",
		"inif",
		"outif",
		"srcmac",
		"dstmac",
		"vlanid",
		"srcvlan",
		"dstvlan",
		"srcas",
		"dstas",
		"srcnet",
		"dstnet",
		"iptos",
		"nexthop",
		"bgpnexthop":
		return true
	default:
		return false
	}
}

func (c *Config) Validate() error {
	if c.Shards <= 0 {
		c.Shards = 512
	}

	if c.SweepInterval.Duration <= 0 {
		c.SweepInterval.Duration = 5 * time.Second
	}

	if c.DefaultCounterMode != CounterModeCumulative &&
		c.DefaultCounterMode != CounterModeDelta {
		return fmt.Errorf(
			"invalid defaultCounterMode %q (expected delta or cumulative)",
			c.DefaultCounterMode,
		)
	}

	if c.CumulativeNonSynMode != CumulativeNonSynModeBaseline &&
		c.CumulativeNonSynMode != CumulativeNonSynModeCount {
		return fmt.Errorf(
			"invalid cumulativeNonSynMode %q",
			c.CumulativeNonSynMode,
		)
	}

	validOutputTypes := map[OutputRecordType]bool{
		RecordNewConnection: true,
		RecordEndConnection: true,
		RecordHeartbeat:     true,
		RecordFlowLog:       true,
	}

	for i, rt := range c.OutputRecordTypes {
		if !validOutputTypes[rt] {
			return fmt.Errorf(
				"outputRecordTypes[%d]: invalid record type %q",
				i,
				rt,
			)
		}
	}

	groups := map[string][]string{}

	for gi, fg := range c.KeyDefinition.FieldGroups {
		if fg.Name == "" {
			return fmt.Errorf(
				"keyDefinition.fieldGroups[%d] has empty name",
				gi,
			)
		}

		if _, exists := groups[fg.Name]; exists {
			return fmt.Errorf("duplicate fieldGroup %q", fg.Name)
		}

		if len(fg.Fields) == 0 {
			return fmt.Errorf(
				"keyDefinition.fieldGroups[%d] (%s) has no fields",
				gi,
				fg.Name,
			)
		}

		for fi, field := range fg.Fields {
			if strings.TrimSpace(field) == "" {
				return fmt.Errorf(
					"keyDefinition.fieldGroups[%d] (%s).fields[%d] is empty",
					gi,
					fg.Name,
					fi,
				)
			}

			if !isKnownHashField(field) {
				return fmt.Errorf(
					"keyDefinition.fieldGroups[%d] (%s).fields[%d]: unknown hash field %q",
					gi,
					fg.Name,
					fi,
					field,
				)
			}
		}

		groups[fg.Name] = fg.Fields
	}

	for _, ref := range c.KeyDefinition.Hash.FieldGroupRefs {
		if _, ok := groups[ref]; !ok {
			return fmt.Errorf("undefined fieldGroupRef %q", ref)
		}
	}

	aEmpty := c.KeyDefinition.Hash.FieldGroupARef == ""
	bEmpty := c.KeyDefinition.Hash.FieldGroupBRef == ""

	if aEmpty != bEmpty {
		return fmt.Errorf(
			"fieldGroupARef and fieldGroupBRef must both be set or both empty",
		)
	}

	if !aEmpty {
		fieldsA, okA := groups[c.KeyDefinition.Hash.FieldGroupARef]
		fieldsB, okB := groups[c.KeyDefinition.Hash.FieldGroupBRef]

		if !okA || !okB {
			return fmt.Errorf("undefined fieldGroupARef or fieldGroupBRef")
		}

		if len(fieldsA) != len(fieldsB) {
			return fmt.Errorf(
				"fieldGroupARef (%d fields) and fieldGroupBRef (%d fields) must have equal length",
				len(fieldsA),
				len(fieldsB),
			)
		}
	}

	if len(c.Scheduling) == 0 {
		return fmt.Errorf("at least one scheduling group is required")
	}

	defaultCount := 0

	for i := range c.Scheduling {
		g := &c.Scheduling[i]

		if g.Name == "" {
			g.Name = fmt.Sprintf("group_%d", i)
		}

		if len(g.Selector) == 0 {
			defaultCount++

			if i != len(c.Scheduling)-1 {
				return fmt.Errorf(
					"default scheduling group %q must be the last entry",
					g.Name,
				)
			}
		}

		if g.EndConnectionTimeout.Duration <= 0 {
			return fmt.Errorf(
				"scheduling group %q requires endConnectionTimeout > 0",
				g.Name,
			)
		}

		if g.TerminatingTimeout.Duration <= 0 {
			g.TerminatingTimeout.Duration = 15 * time.Second
		}

		if g.HeartbeatInterval.Duration <= 0 {
			g.HeartbeatInterval.Duration = 60 * time.Second
		}

		if g.IdleHeartbeatInterval.Duration < 0 {
			return fmt.Errorf(
				"scheduling group %q requires idleHeartbeatInterval >= 0",
				g.Name,
			)
		}

		for k := range g.Selector {
			switch normalizeConfigKey(k) {
			case "proto", "port":
			default:
				return fmt.Errorf(
					"scheduling[%d] (%s): invalid selector field %q (allowed: Proto, Port)",
					i,
					g.Name,
					k,
				)
			}
		}
	}

	if defaultCount != 1 {
		return fmt.Errorf(
			"expected exactly 1 default scheduling group, got %d",
			defaultCount,
		)
	}

	for i := range c.CounterRules {
		r := &c.CounterRules[i]

		r.prefixes = nil

		if r.Name == "" {
			r.Name = fmt.Sprintf("rule_%d", i)
		}

		applySampling := c.ApplySamplingRate
		if r.ApplySamplingRate != nil {
			applySampling = *r.ApplySamplingRate
		}
		if applySampling && r.CounterMode != CounterModeDelta {
			return fmt.Errorf("counterRules[%d] (%s): applySamplingRate is only allowed when counterMode is delta", i, r.Name)
		}

		if r.CounterMode != CounterModeCumulative &&
			r.CounterMode != CounterModeDelta {
			return fmt.Errorf(
				"counterRules[%d] (%s): invalid counterMode %q",
				i,
				r.Name,
				r.CounterMode,
			)
		}

		if r.CumulativeNonSynMode != "" &&
			r.CumulativeNonSynMode != CumulativeNonSynModeBaseline &&
			r.CumulativeNonSynMode != CumulativeNonSynModeCount {
			return fmt.Errorf(
				"counterRules[%d] (%s): invalid cumulativeNonSynMode %q",
				i,
				r.Name,
				r.CumulativeNonSynMode,
			)
		}

		r.FlowType = strings.ToUpper(strings.TrimSpace(r.FlowType))

		for _, rawAddr := range r.SamplerAddresses {
			prefixes, err := parseIPOrPrefixes(rawAddr)
			if err != nil {
				return fmt.Errorf(
					"counterRules[%d] (%s): invalid samplerAddress %q: %w",
					i,
					r.Name,
					rawAddr,
					err,
				)
			}

			r.prefixes = append(r.prefixes, prefixes...)
		}
	}

	validFlowTypes := map[string]bool{
		"":           true,
		"SFLOW_5":    true,
		"NETFLOW_V5": true,
		"NETFLOW_V9": true,
		"IPFIX":      true,
	}

	for i := range c.CounterRules {
		if !validFlowTypes[c.CounterRules[i].FlowType] {
			return fmt.Errorf(
				"counterRules[%d] (%s): invalid flowType %q (allowed: sflow_5, netflow_v5, netflow_v9, ipfix)",
				i,
				c.CounterRules[i].Name,
				c.CounterRules[i].FlowType,
			)
		}
	}

	if err := loadCommunicationRules(c); err != nil {
		return err
	}

	return nil
}
