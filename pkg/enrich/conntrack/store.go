package conntrack

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zeebo/xxh3"

	flowpb "github.com/netsampler/goflow2/v3/pb"
	"github.com/netsampler/goflow2/v3/pkg/enrich"
)

const (
	tcpFlagFIN uint32 = 0x01
	tcpFlagSYN uint32 = 0x02
	tcpFlagRST uint32 = 0x04
	tcpFlagACK uint32 = 0x10

	flagABIsForward uint8 = 1 << 0
	flagTerminating uint8 = 1 << 1
	flagReported    uint8 = 1 << 2
	flagInitAB      uint8 = 1 << 3
	flagInitBA      uint8 = 1 << 4
	flagFinAB       uint8 = 1 << 5
	flagFinBA       uint8 = 1 << 6
	flagRSTSeen     uint8 = 1 << 7

	swapMethodFirstSeen uint8 = iota
	swapMethodSyn
	swapMethodSynAckSwap
	swapMethodCommunicationRule
	swapMethodCommunicationRuleSwap
	swapMethodIanaPort
	swapMethodIanaPortSwap
	swapMethodPortWellKnown
	swapMethodPortWellKnownSwap
)

// CanonicalKey ist ein 16-Byte XXH3-128 Hash -> pointer-frei, Zero-GC, 116 Bytes kleiner pro Flow!
type CanonicalKey [16]byte

func (k CanonicalKey) String() string {
	return hex.EncodeToString(k[:])
}

func swapMethodName(code uint8) string {
	switch code {
	case swapMethodSyn:
		return "syn"
	case swapMethodSynAckSwap:
		return "syn_ack_swap"
	case swapMethodCommunicationRule:
		return "communication_rule"
	case swapMethodCommunicationRuleSwap:
		return "communication_rule_swap"
	case swapMethodIanaPort:
		return "iana_port"
	case swapMethodIanaPortSwap:
		return "iana_port_swap"
	case swapMethodPortWellKnown:
		return "port_well_known"
	case swapMethodPortWellKnownSwap:
		return "port_well_known_swap"
	default:
		return "first_seen"
	}
}

func swapMethodCode(name string) uint8 {
	switch name {
	case "syn":
		return swapMethodSyn
	case "syn_ack_swap":
		return swapMethodSynAckSwap
	case "communication_rule":
		return swapMethodCommunicationRule
	case "communication_rule_swap":
		return swapMethodCommunicationRuleSwap
	case "iana_port":
		return swapMethodIanaPort
	case "iana_port_swap":
		return swapMethodIanaPortSwap
	case "port_well_known":
		return swapMethodPortWellKnown
	case "port_well_known_swap":
		return swapMethodPortWellKnownSwap
	default:
		return swapMethodFirstSeen
	}
}

type LongTermState struct {
	LastBytesAB   uint64
	LastBytesBA   uint64
	LastPacketsAB uint64
	LastPacketsBA uint64

	LastStartNsAB uint64
	LastEndNsAB   uint64
	LastStartNsBA uint64
	LastEndNsBA   uint64

	LastSeenSec uint32
	ExpirySec   uint32
	NextHbSec   uint32
	GroupIdx    uint16
	Flags       uint8
	SwapMethod  uint8

	CommunicationRuleName           string
	CommunicationRuleSkipCandidates string

	LastMsg *flowpb.FlowMessage
}

type ShortTermWindow struct {
	LatestMsg       *flowpb.FlowMessage
	HashID          CanonicalKey
	BytesABDelta    uint64
	BytesBADelta    uint64
	PacketsABDelta  uint64
	PacketsBADelta  uint64
	MinStartNs      uint64
	MaxEndNs        uint64
	UnionTCPFlags   uint32
	TCPFlagsHistory []uint8
	UpdateCount     uint32
}

type shard struct {
	mu        sync.Mutex
	longTerm  map[CanonicalKey]LongTermState
	shortTerm map[CanonicalKey]*ShortTermWindow
}

type compiledHashPlan struct {
	refFields []string
	fieldsA   []string
	fieldsB   []string
	isBidi    bool
}

type initiatorDecision struct {
	initiatorIsSrc                  bool
	method                          string
	filename                        string
	communicationRuleName           string
	communicationRuleSkipCandidates string
}

func compileHashPlan(kd *KeyDefinition) *compiledHashPlan {
	groups := make(map[string][]string, len(kd.FieldGroups))
	for _, fg := range kd.FieldGroups {
		groups[fg.Name] = fg.Fields
	}
	var refs []string
	for _, r := range kd.Hash.FieldGroupRefs {
		refs = append(refs, groups[r]...)
	}
	plan := &compiledHashPlan{refFields: refs}
	if kd.Hash.FieldGroupARef != "" && kd.Hash.FieldGroupBRef != "" {
		plan.fieldsA = groups[kd.Hash.FieldGroupARef]
		plan.fieldsB = groups[kd.Hash.FieldGroupBRef]
		plan.isBidi = true
	}
	return plan
}

func appendIPBytes(dst []byte, raw []byte) []byte {
	if len(raw) == 0 {
		return dst
	}
	if addr, ok := netip.AddrFromSlice(raw); ok {
		addr = addr.Unmap()
		if addr.Is4() {
			b := addr.As4()
			return append(dst, b[:]...)
		}
		b := addr.As16()
		return append(dst, b[:]...)
	}
	return append(dst, raw...)
}

func appendFieldBytes(dst []byte, msg *flowpb.FlowMessage, field string) ([]byte, error) {
	hasPorts := isSupportedTransport(msg.Proto)
	switch normalizeConfigKey(field) {
	case "sampleraddress":
		return appendIPBytes(dst, msg.SamplerAddress), nil
	case "srcaddr":
		return appendIPBytes(dst, msg.SrcAddr), nil
	case "dstaddr":
		return appendIPBytes(dst, msg.DstAddr), nil
	case "nexthop":
		return appendIPBytes(dst, msg.NextHop), nil
	case "bgpnexthop":
		return appendIPBytes(dst, msg.BgpNextHop), nil
	case "srcport":
		if !hasPorts {
			return binary.BigEndian.AppendUint32(dst, 0), nil
		}
		return binary.BigEndian.AppendUint32(dst, msg.SrcPort), nil
	case "dstport":
		if !hasPorts {
			return binary.BigEndian.AppendUint32(dst, 0), nil
		}
		return binary.BigEndian.AppendUint32(dst, msg.DstPort), nil
	case "proto":
		return binary.BigEndian.AppendUint32(dst, msg.Proto), nil
	case "etype":
		return binary.BigEndian.AppendUint32(dst, msg.Etype), nil
	case "inif":
		return binary.BigEndian.AppendUint32(dst, msg.InIf), nil
	case "outif":
		return binary.BigEndian.AppendUint32(dst, msg.OutIf), nil
	case "srcmac":
		return binary.BigEndian.AppendUint64(dst, msg.SrcMac), nil
	case "dstmac":
		return binary.BigEndian.AppendUint64(dst, msg.DstMac), nil
	case "vlanid":
		return binary.BigEndian.AppendUint32(dst, msg.VlanId), nil
	case "srcvlan":
		return binary.BigEndian.AppendUint32(dst, msg.SrcVlan), nil
	case "dstvlan":
		return binary.BigEndian.AppendUint32(dst, msg.DstVlan), nil
	case "srcas":
		return binary.BigEndian.AppendUint32(dst, msg.SrcAs), nil
	case "dstas":
		return binary.BigEndian.AppendUint32(dst, msg.DstAs), nil
	case "srcnet":
		return binary.BigEndian.AppendUint32(dst, msg.SrcNet), nil
	case "dstnet":
		return binary.BigEndian.AppendUint32(dst, msg.DstNet), nil
	case "iptos":
		return binary.BigEndian.AppendUint32(dst, msg.IpTos), nil
	default:
		return dst, fmt.Errorf("unknown hash field %q", field)
	}
}

func (p *compiledHashPlan) buildKey(msg *flowpb.FlowMessage, metrics *Metrics) (CanonicalKey, bool, uint64, bool) {
	var stackRefs [64]byte
	var stackA [64]byte
	var stackB [64]byte

	bufRefs := stackRefs[:0]
	for _, f := range p.refFields {
		var err error
		bufRefs, err = appendFieldBytes(bufRefs, msg, f)
		if err != nil {
			metrics.HashErrors.WithLabelValues(f).Inc()
			return CanonicalKey{}, false, 0, false
		}
	}

	bufA := stackA[:0]
	for _, f := range p.fieldsA {
		var err error
		bufA, err = appendFieldBytes(bufA, msg, f)
		if err != nil {
			metrics.HashErrors.WithLabelValues(f).Inc()
			return CanonicalKey{}, false, 0, false
		}
	}

	bufB := stackB[:0]
	for _, f := range p.fieldsB {
		var err error
		bufB, err = appendFieldBytes(bufB, msg, f)
		if err != nil {
			metrics.HashErrors.WithLabelValues(f).Inc()
			return CanonicalKey{}, false, 0, false
		}
	}

	var key CanonicalKey
	isForward := true

	if p.isBidi && bytes.Compare(bufA, bufB) > 0 {
		isForward = false
		bufA, bufB = bufB, bufA
	}

	var stackRaw [256]byte
	raw := stackRaw[:0]
	raw = append(raw, bufRefs...)
	raw = append(raw, bufA...)
	raw = append(raw, bufB...)

	h128 := xxh3.Hash128(raw)
	binary.BigEndian.PutUint64(key[0:8], h128.Hi)
	binary.BigEndian.PutUint64(key[8:16], h128.Lo)
	return key, isForward, h128.Lo, true
}

func cloneFlowMsg(src *flowpb.FlowMessage) *flowpb.FlowMessage {
	if src == nil {
		return nil
	}
	dst := *src
	if len(src.SamplerAddress) > 0 {
		dst.SamplerAddress = append([]byte(nil), src.SamplerAddress...)
	}
	if len(src.SrcAddr) > 0 {
		dst.SrcAddr = append([]byte(nil), src.SrcAddr...)
	}
	if len(src.DstAddr) > 0 {
		dst.DstAddr = append([]byte(nil), src.DstAddr...)
	}
	if len(src.NextHop) > 0 {
		dst.NextHop = append([]byte(nil), src.NextHop...)
	}
	if len(src.BgpNextHop) > 0 {
		dst.BgpNextHop = append([]byte(nil), src.BgpNextHop...)
	}
	return &dst
}

func swapConfiguredPair(msg *flowpb.FlowMessage, fieldA, fieldB string) {
	normA := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fieldA), "_", ""))
	normB := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fieldB), "_", ""))

	switch {
	case (normA == "srcaddr" && normB == "dstaddr") || (normA == "dstaddr" && normB == "srcaddr"):
		msg.SrcAddr, msg.DstAddr = msg.DstAddr, msg.SrcAddr
	case (normA == "srcport" && normB == "dstport") || (normA == "dstport" && normB == "srcport"):
		msg.SrcPort, msg.DstPort = msg.DstPort, msg.SrcPort
	case (normA == "inif" && normB == "outif") || (normA == "outif" && normB == "inif"):
		msg.InIf, msg.OutIf = msg.OutIf, msg.InIf
	case (normA == "srcmac" && normB == "dstmac") || (normA == "dstmac" && normB == "srcmac"):
		msg.SrcMac, msg.DstMac = msg.DstMac, msg.SrcMac
	case (normA == "srcas" && normB == "dstas") || (normA == "dstas" && normB == "srcas"):
		msg.SrcAs, msg.DstAs = msg.DstAs, msg.SrcAs
	case (normA == "srcnet" && normB == "dstnet") || (normA == "dstnet" && normB == "srcnet"):
		msg.SrcNet, msg.DstNet = msg.DstNet, msg.SrcNet
	case (normA == "srcvlan" && normB == "dstvlan") || (normA == "dstvlan" && normB == "srcvlan"):
		msg.SrcVlan, msg.DstVlan = msg.DstVlan, msg.SrcVlan
	}
}

func routerLabel(msg *flowpb.FlowMessage) string {
	if msg == nil || len(msg.SamplerAddress) == 0 {
		return "unknown"
	}
	if addr, ok := netip.AddrFromSlice(msg.SamplerAddress); ok {
		return addr.Unmap().String()
	}
	return "unknown"
}

func detectInitiatorIsSrc(msg *flowpb.FlowMessage, cfg *Config, metrics *Metrics) initiatorDecision {
	start := time.Now()
	defer func() {
		if metrics != nil {
			metrics.StageDuration.WithLabelValues("lookup").Observe(time.Since(start).Seconds())
		}
	}()

	decision := initiatorDecision{
		initiatorIsSrc: true,
		method:         "first_seen",
		filename:       "none",
	}

	if msg == nil || cfg == nil {
		return decision
	}

	if msg.Proto == syscall.IPPROTO_TCP {
		switch msg.TcpFlags {
		case tcpFlagSYN:
			decision.initiatorIsSrc = true
			decision.method = "syn"
			return decision
		case tcpFlagSYN | tcpFlagACK:
			if cfg.TCPFlags.SwapAB {
				decision.initiatorIsSrc = false
				decision.method = "syn_ack_swap"
				return decision
			}
		}
	}

	if cfg.communicationRules != nil {
		lookup := cfg.communicationRules.lookup(msg)
		if lookup.matched {
			decision.initiatorIsSrc = lookup.srcIsClient
			if lookup.srcIsClient {
				decision.method = "communication_rule"
			} else {
				decision.method = "communication_rule_swap"
			}
			decision.filename = lookup.fileName
			decision.communicationRuleName = lookup.ruleName
			return decision
		}

		if lookup.ambiguous {
			decision.communicationRuleName = lookup.ruleName
			decision.communicationRuleSkipCandidates = lookup.skipCandidates
		}
	}

	if cfg.UseIanaPorts {
		srcIANA := isIANAServerPort(msg.Proto, msg.SrcPort)
		dstIANA := isIANAServerPort(msg.Proto, msg.DstPort)
		if dstIANA && !srcIANA {
			decision.initiatorIsSrc = true
			decision.method = "iana_port"
			decision.filename = "none"
			return decision
		}
		if srcIANA && !dstIANA {
			decision.initiatorIsSrc = false
			decision.method = "iana_port_swap"
			decision.filename = "none"
			return decision
		}
	}

	if cfg.UsePrivilegedPortFallback {
		srcP, dstP := msg.SrcPort, msg.DstPort
		if dstP > 0 && srcP > 0 && srcP != dstP {
			if dstP < 1024 && srcP >= 1024 {
				decision.initiatorIsSrc = true
				decision.method = "port_well_known"
				decision.filename = "none"
				return decision
			}
			if srcP < 1024 && dstP >= 1024 {
				decision.initiatorIsSrc = false
				decision.method = "port_well_known_swap"
				decision.filename = "none"
				return decision
			}
		}
	}

	decision.initiatorIsSrc = true
	decision.method = "first_seen"
	decision.filename = "none"
	return decision
}

func isSupportedTransport(proto uint32) bool {
	return proto == syscall.IPPROTO_TCP ||
		proto == syscall.IPPROTO_UDP ||
		proto == syscall.IPPROTO_SCTP
}

func addCommunicationRuleExtras(extra map[string]any, ruleName, skipCandidates string) map[string]any {
	if ruleName == "" && skipCandidates == "" {
		return extra
	}

	if extra == nil {
		extra = make(map[string]any, 2)
	}

	if ruleName != "" {
		extra["_communicationRuleName"] = ruleName
	}

	if skipCandidates != "" {
		extra["_communicationRuleSkipCandidates"] = skipCandidates
	}

	return extra
}

func buildEnvelopeFromWindow(
	plan *compiledHashPlan,
	state LongTermState,
	win *ShortTermWindow,
	recType OutputRecordType,
	isFirst bool,
) *enrich.FlowEnvelope {
	msgCopy := *win.LatestMsg
	msgCopy.Bytes = 0
	msgCopy.Packets = 0
	if win.MinStartNs > 0 {
		msgCopy.TimeFlowStartNs = win.MinStartNs
	}
	if win.MaxEndNs > 0 {
		msgCopy.TimeFlowEndNs = win.MaxEndNs
	}
	msgCopy.TcpFlags = win.UnionTCPFlags

	msgCopy.SamplerAddress = append([]byte(nil), win.LatestMsg.SamplerAddress...)
	msgCopy.SrcAddr = append([]byte(nil), win.LatestMsg.SrcAddr...)
	msgCopy.DstAddr = append([]byte(nil), win.LatestMsg.DstAddr...)
	if len(win.LatestMsg.NextHop) > 0 {
		msgCopy.NextHop = append([]byte(nil), win.LatestMsg.NextHop...)
	}
	if len(win.LatestMsg.BgpNextHop) > 0 {
		msgCopy.BgpNextHop = append([]byte(nil), win.LatestMsg.BgpNextHop...)
	}
	srcAB, _ := netip.AddrFromSlice(msgCopy.SrcAddr)
	dstAB, _ := netip.AddrFromSlice(msgCopy.DstAddr)

	extra := map[string]any{
		"_swapMethod": swapMethodName(state.SwapMethod),
	}
	extra = addCommunicationRuleExtras(
		extra,
		state.CommunicationRuleName,
		state.CommunicationRuleSkipCandidates,
	)

	return &enrich.FlowEnvelope{
		Msg:          &msgCopy,
		HasConnTrack: true,
		HashID:       [16]byte(win.HashID),
		RecordType:   string(recType),
		IsFirst:      isFirst,
		SrcAddrAB:    srcAB.Unmap(),
		DstAddrAB:    dstAB.Unmap(),
		SrcPortAB:    uint16(msgCopy.SrcPort),
		DstPortAB:    uint16(msgCopy.DstPort),

		BytesABDelta:   win.BytesABDelta,
		BytesBADelta:   win.BytesBADelta,
		PacketsABDelta: win.PacketsABDelta,
		PacketsBADelta: win.PacketsBADelta,
		NumFlowLogs:    win.UpdateCount,
		TCPFlagsList:   append([]uint8(nil), win.TCPFlagsHistory...),
		Extra:          extra,
	}
}
