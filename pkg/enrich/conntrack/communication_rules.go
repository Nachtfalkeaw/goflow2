package conntrack

import (
	"bytes"
	"fmt"
	"log/slog"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	flowpb "github.com/netsampler/goflow2/v3/pb"
	"gopkg.in/yaml.v3"
)

type communicationRulesDocument struct {
	CommunicationRules []CommunicationRule `yaml:"communicationRules"`
}

type ruleBitset []uint64

type communicationRuleSet struct {
	rules []CommunicationRule
	words int

	allBits ruleBitset

	protoAny   ruleBitset
	protoIndex [256]ruleBitset

	samplerIndex    communicationPrefixIndex
	clientAddrIndex communicationPrefixIndex
	serverAddrIndex communicationPrefixIndex

	clientPortAny   ruleBitset
	serverPortAny   ruleBitset
	clientPortIndex [65536]ruleBitset
	serverPortIndex [65536]ruleBitset
}

type communicationPrefixTrieNode struct {
	zero *communicationPrefixTrieNode
	one  *communicationPrefixTrieNode
	bits ruleBitset
}

type communicationPrefixIndex struct {
	ipv4 *communicationPrefixTrieNode
	ipv6 *communicationPrefixTrieNode
	any  ruleBitset
}

type communicationEndpoint struct {
	addr    netip.Addr
	hasAddr bool
	port    uint32
}

type communicationMatchScore struct {
	bothSides   int
	addrScore   int
	portScore   int
	protoScore  int
	filterCount int
	samplerBits int
}

type communicationRuleCandidate struct {
	rule     *CommunicationRule
	score    communicationMatchScore
	srcToDst bool
}

type communicationRuleLookup struct {
	matched        bool
	ambiguous      bool
	srcIsClient    bool
	ruleName       string
	fileName       string
	skipCandidates string
}

func parseProtoSpec(raw string) ([]uint32, error) {
	var out []uint32

	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}

		proto, err := strconv.ParseUint(s, 10, 32)
		if err != nil || proto > 255 {
			return nil, fmt.Errorf("invalid proto %q", s)
		}

		out = append(out, uint32(proto))
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("empty proto specification")
	}

	return out, nil
}

func loadCommunicationRules(cfg *Config) error {
	cfg.communicationRules = nil

	if len(cfg.CommunicationRulesPath) == 0 {
		return nil
	}

	var files []string

	for _, pattern := range cfg.CommunicationRulesPath {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}

		matches, err := filepath.Glob(pattern)
		if err != nil {
			return fmt.Errorf("communicationRulesPath %q: invalid glob: %w", pattern, err)
		}
		if len(matches) == 0 {
			return fmt.Errorf("communicationRulesPath %q matched no files", pattern)
		}

		sort.Strings(matches)
		files = append(files, matches...)
	}

	if len(files) == 0 {
		return nil
	}

	baseNames := make(map[string]string, len(files))
	globalNames := make(map[string]string)
	normalizedRules := make(map[string]string)
	var rules []CommunicationRule

	for _, file := range files {
		base := filepath.Base(file)
		if previous, exists := baseNames[base]; exists {
			return fmt.Errorf(
				"communication rules file basename %q is used more than once: %q and %q",
				base,
				previous,
				file,
			)
		}
		baseNames[base] = file

		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read communication rules %q: %w", file, err)
		}

		var doc communicationRulesDocument
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil {
			return fmt.Errorf("parse communication rules %q: %w", file, err)
		}

		if len(doc.CommunicationRules) == 0 {
			return fmt.Errorf("communication rules file %q contains no communicationRules", file)
		}

		fileNames := make(map[string]struct{})

		for i := range doc.CommunicationRules {
			r := doc.CommunicationRules[i]
			r.Name = strings.TrimSpace(r.Name)
			r.sourceFile = base
			r.sourcePath = file
			r.sourceOrder = len(rules)

			if r.Name == "" {
				return fmt.Errorf(
					"communicationRules %q[%d]: name is required",
					file,
					i,
				)
			}

			if _, exists := fileNames[r.Name]; exists {
				return fmt.Errorf(
					"communicationRules %q[%d] (%s): duplicate rule name in same file",
					file,
					i,
					r.Name,
				)
			}
			fileNames[r.Name] = struct{}{}

			if previous, exists := globalNames[r.Name]; exists {
				return fmt.Errorf(
					"communicationRules %q[%d] (%s): rule name already used in %s",
					file,
					i,
					r.Name,
					previous,
				)
			}
			globalNames[r.Name] = file

			if err := compileCommunicationRule(&r); err != nil {
				return fmt.Errorf(
					"communicationRules %q[%d] (%s): %w",
					file,
					i,
					r.Name,
					err,
				)
			}

			if previous, exists := normalizedRules[r.normalizedKey]; exists {
				return fmt.Errorf(
					"communicationRules %q[%d] (%s): duplicate normalized match content already used by %s",
					file,
					i,
					r.Name,
					previous,
				)
			}
			normalizedRules[r.normalizedKey] = r.Name

			rules = append(rules, r)
		}
	}

	set := buildCommunicationRuleSet(rules)
	cfg.communicationRules = set

	slog.Info("conntrack: communication rules loaded",
		slog.Int("files", len(files)),
		slog.Int("rules", len(rules)),
		slog.Int("bitset_words", set.words),
	)

	return nil
}

func compileCommunicationRule(r *CommunicationRule) error {
	r.samplerPrefixes = nil
	r.clientPrefixes = nil
	r.serverPrefixes = nil
	r.clientPortRanges = nil
	r.serverPortRanges = nil
	r.protos = nil

	for _, raw := range r.SamplerAddresses {
		prefixes, err := parseIPOrPrefixes(raw)
		if err != nil {
			return fmt.Errorf("invalid samplerAddress %q: %w", raw, err)
		}
		r.samplerPrefixes = append(r.samplerPrefixes, prefixes...)
	}

	for _, raw := range r.ClientAddresses {
		prefixes, err := parseIPOrPrefixes(raw)
		if err != nil {
			return fmt.Errorf("invalid clientAddress %q: %w", raw, err)
		}
		r.clientPrefixes = append(r.clientPrefixes, prefixes...)
	}

	for _, raw := range r.ServerAddresses {
		prefixes, err := parseIPOrPrefixes(raw)
		if err != nil {
			return fmt.Errorf("invalid serverAddress %q: %w", raw, err)
		}
		r.serverPrefixes = append(r.serverPrefixes, prefixes...)
	}

	for _, raw := range r.ClientPorts {
		ranges, err := parsePortSpec(raw)
		if err != nil {
			return fmt.Errorf("invalid clientPorts %q: %w", raw, err)
		}
		r.clientPortRanges = append(r.clientPortRanges, ranges...)
	}

	for _, raw := range r.ServerPorts {
		ranges, err := parsePortSpec(raw)
		if err != nil {
			return fmt.Errorf("invalid serverPorts %q: %w", raw, err)
		}
		r.serverPortRanges = append(r.serverPortRanges, ranges...)
	}

	r.protos = append(r.protos, r.Proto...)

	r.samplerPrefixes = normalizePrefixes(r.samplerPrefixes)
	r.clientPrefixes = normalizePrefixes(r.clientPrefixes)
	r.serverPrefixes = normalizePrefixes(r.serverPrefixes)
	r.clientPortRanges = normalizePortRanges(r.clientPortRanges)
	r.serverPortRanges = normalizePortRanges(r.serverPortRanges)
	r.protos = normalizeProtos(r.protos)

	if len(r.samplerPrefixes) == 0 &&
		len(r.clientPrefixes) == 0 &&
		len(r.serverPrefixes) == 0 &&
		len(r.clientPortRanges) == 0 &&
		len(r.serverPortRanges) == 0 &&
		len(r.protos) == 0 {
		return fmt.Errorf("at least one filter is required")
	}

	if len(r.clientPortRanges) > 0 || len(r.serverPortRanges) > 0 {
		if len(r.protos) > 0 {
			hasTransportProto := false
			for _, proto := range r.protos {
				if isSupportedTransport(proto) {
					hasTransportProto = true
					break
				}
			}
			if !hasTransportProto {
				return fmt.Errorf("port filters require at least one transport proto (tcp=6, udp=17, sctp=132) or no proto filter")
			}
		}
	}

	r.normalizedKey = communicationRuleNormalizedKey(r)
	return nil
}

func buildCommunicationRuleSet(rules []CommunicationRule) *communicationRuleSet {
	words := (len(rules) + 63) / 64
	if words == 0 {
		words = 1
	}

	s := &communicationRuleSet{
		rules:           rules,
		words:           words,
		allBits:         newRuleBitset(words),
		protoAny:        newRuleBitset(words),
		clientPortAny:   newRuleBitset(words),
		serverPortAny:   newRuleBitset(words),
		samplerIndex:    communicationPrefixIndex{any: newRuleBitset(words)},
		clientAddrIndex: communicationPrefixIndex{any: newRuleBitset(words)},
		serverAddrIndex: communicationPrefixIndex{any: newRuleBitset(words)},
	}

	for i := 0; i < len(s.protoIndex); i++ {
		s.protoIndex[i] = newRuleBitset(words)
	}

	for i := range rules {
		r := &s.rules[i]
		bitsetSet(s.allBits, i)

		if len(r.protos) == 0 {
			bitsetSet(s.protoAny, i)
		} else {
			for _, proto := range r.protos {
				if proto <= 255 {
					bitsetSet(s.protoIndex[proto], i)
				}
			}
		}

		if len(r.samplerPrefixes) == 0 {
			bitsetSet(s.samplerIndex.any, i)
		} else {
			for _, prefix := range r.samplerPrefixes {
				s.samplerIndex.insert(prefix, i, words)
			}
		}

		if len(r.clientPrefixes) == 0 {
			bitsetSet(s.clientAddrIndex.any, i)
		} else {
			for _, prefix := range r.clientPrefixes {
				s.clientAddrIndex.insert(prefix, i, words)
			}
		}

		if len(r.serverPrefixes) == 0 {
			bitsetSet(s.serverAddrIndex.any, i)
		} else {
			for _, prefix := range r.serverPrefixes {
				s.serverAddrIndex.insert(prefix, i, words)
			}
		}

		if len(r.clientPortRanges) == 0 {
			bitsetSet(s.clientPortAny, i)
		} else {
			for _, portRange := range r.clientPortRanges {
				for port := uint32(portRange.Min); port <= uint32(portRange.Max); port++ {
					s.setClientPortBit(uint16(port), i)
				}
			}
		}

		if len(r.serverPortRanges) == 0 {
			bitsetSet(s.serverPortAny, i)
		} else {
			for _, portRange := range r.serverPortRanges {
				for port := uint32(portRange.Min); port <= uint32(portRange.Max); port++ {
					s.setServerPortBit(uint16(port), i)
				}
			}
		}
	}

	return s
}

func newRuleBitset(words int) ruleBitset {
	return make(ruleBitset, words)
}

func bitsetSet(b ruleBitset, index int) {
	b[index/64] |= uint64(1) << uint(index%64)
}

func bitsetCopy(dst, src ruleBitset) {
	copy(dst, src)
}

func bitsetClear(dst ruleBitset) {
	for i := range dst {
		dst[i] = 0
	}
}

func bitsetOrInto(dst, src ruleBitset) {
	for i := range dst {
		dst[i] |= src[i]
	}
}

func bitsetAndInto(dst, src ruleBitset) {
	for i := range dst {
		dst[i] &= src[i]
	}
}

func bitsetIsZero(src ruleBitset) bool {
	for _, word := range src {
		if word != 0 {
			return false
		}
	}
	return true
}

func bitsetForScratch(words int, stack *[8]uint64) ruleBitset {
	if words <= len(stack) {
		return stack[:words]
	}
	return make(ruleBitset, words)
}

func (s *communicationRuleSet) setClientPortBit(port uint16, ruleIndex int) {
	if s.clientPortIndex[port] == nil {
		s.clientPortIndex[port] = newRuleBitset(s.words)
	}
	bitsetSet(s.clientPortIndex[port], ruleIndex)
}

func (s *communicationRuleSet) setServerPortBit(port uint16, ruleIndex int) {
	if s.serverPortIndex[port] == nil {
		s.serverPortIndex[port] = newRuleBitset(s.words)
	}
	bitsetSet(s.serverPortIndex[port], ruleIndex)
}

func (idx *communicationPrefixIndex) insert(prefix netip.Prefix, ruleIndex int, words int) {
	prefix = prefix.Masked()
	addr := prefix.Addr().Unmap()
	bitCount := prefix.Bits()

	if addr.Is4() {
		if idx.ipv4 == nil {
			idx.ipv4 = &communicationPrefixTrieNode{}
		}
		insertCommunicationPrefix(idx.ipv4, addr, bitCount, ruleIndex, words)
		return
	}

	if addr.Is6() {
		if idx.ipv6 == nil {
			idx.ipv6 = &communicationPrefixTrieNode{}
		}
		insertCommunicationPrefix(idx.ipv6, addr, bitCount, ruleIndex, words)
	}
}

func insertCommunicationPrefix(
	root *communicationPrefixTrieNode,
	addr netip.Addr,
	bitCount int,
	ruleIndex int,
	words int,
) {
	node := root

	if addr.Is4() {
		raw := addr.As4()

		for bitIndex := 0; bitIndex < bitCount; bitIndex++ {
			bit := (raw[bitIndex/8] >> uint(7-(bitIndex%8))) & 1
			if bit == 0 {
				if node.zero == nil {
					node.zero = &communicationPrefixTrieNode{}
				}
				node = node.zero
			} else {
				if node.one == nil {
					node.one = &communicationPrefixTrieNode{}
				}
				node = node.one
			}
		}

		if node.bits == nil {
			node.bits = newRuleBitset(words)
		}
		bitsetSet(node.bits, ruleIndex)
		return
	}

	raw := addr.As16()

	for bitIndex := 0; bitIndex < bitCount; bitIndex++ {
		bit := (raw[bitIndex/8] >> uint(7-(bitIndex%8))) & 1
		if bit == 0 {
			if node.zero == nil {
				node.zero = &communicationPrefixTrieNode{}
			}
			node = node.zero
		} else {
			if node.one == nil {
				node.one = &communicationPrefixTrieNode{}
			}
			node = node.one
		}
	}

	if node.bits == nil {
		node.bits = newRuleBitset(words)
	}
	bitsetSet(node.bits, ruleIndex)
}

func (idx *communicationPrefixIndex) apply(
	candidates ruleBitset,
	addr netip.Addr,
	hasAddr bool,
	temp ruleBitset,
) {
	bitsetClear(temp)
	bitsetOrInto(temp, idx.any)

	if hasAddr && addr.IsValid() {
		addr = addr.Unmap()
		if addr.Is4() {
			lookupCommunicationPrefixInto(idx.ipv4, addr, temp)
		} else if addr.Is6() {
			lookupCommunicationPrefixInto(idx.ipv6, addr, temp)
		}
	}

	bitsetAndInto(candidates, temp)
}

func lookupCommunicationPrefixInto(
	root *communicationPrefixTrieNode,
	addr netip.Addr,
	dst ruleBitset,
) {
	if root == nil || !addr.IsValid() {
		return
	}

	addr = addr.Unmap()
	node := root

	if node.bits != nil {
		bitsetOrInto(dst, node.bits)
	}

	if addr.Is4() {
		raw := addr.As4()

		for bitIndex := 0; bitIndex < 32; bitIndex++ {
			bit := (raw[bitIndex/8] >> uint(7-(bitIndex%8))) & 1
			if bit == 0 {
				node = node.zero
			} else {
				node = node.one
			}

			if node == nil {
				return
			}

			if node.bits != nil {
				bitsetOrInto(dst, node.bits)
			}
		}

		return
	}

	if addr.Is6() {
		raw := addr.As16()

		for bitIndex := 0; bitIndex < 128; bitIndex++ {
			bit := (raw[bitIndex/8] >> uint(7-(bitIndex%8))) & 1
			if bit == 0 {
				node = node.zero
			} else {
				node = node.one
			}

			if node == nil {
				return
			}

			if node.bits != nil {
				bitsetOrInto(dst, node.bits)
			}
		}
	}
}

func (s *communicationRuleSet) applyProtoIndex(
	candidates ruleBitset,
	proto uint32,
	temp ruleBitset,
) {
	bitsetClear(temp)
	bitsetOrInto(temp, s.protoAny)

	if proto <= 255 {
		bitsetOrInto(temp, s.protoIndex[proto])
	}

	bitsetAndInto(candidates, temp)
}

func (s *communicationRuleSet) applyClientPortIndex(
	candidates ruleBitset,
	proto uint32,
	port uint32,
	temp ruleBitset,
) {
	bitsetClear(temp)
	bitsetOrInto(temp, s.clientPortAny)

	if isSupportedTransport(proto) && port > 0 && port <= 65535 {
		if indexed := s.clientPortIndex[uint16(port)]; indexed != nil {
			bitsetOrInto(temp, indexed)
		}
	}

	bitsetAndInto(candidates, temp)
}

func (s *communicationRuleSet) applyServerPortIndex(
	candidates ruleBitset,
	proto uint32,
	port uint32,
	temp ruleBitset,
) {
	bitsetClear(temp)
	bitsetOrInto(temp, s.serverPortAny)

	if isSupportedTransport(proto) && port > 0 && port <= 65535 {
		if indexed := s.serverPortIndex[uint16(port)]; indexed != nil {
			bitsetOrInto(temp, indexed)
		}
	}

	bitsetAndInto(candidates, temp)
}

func normalizePrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}

	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		out = append(out, p.Masked())
	}

	sort.Slice(out, func(i, j int) bool {
		ai := out[i].Addr().Unmap()
		aj := out[j].Addr().Unmap()
		if ai.Compare(aj) != 0 {
			return ai.Compare(aj) < 0
		}
		return out[i].Bits() < out[j].Bits()
	})

	dedup := out[:0]
	var last string
	for _, p := range out {
		key := p.String()
		if key == last {
			continue
		}
		last = key
		dedup = append(dedup, p)
	}

	return dedup
}

func normalizePortRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}

	out := append([]PortRange(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Min != out[j].Min {
			return out[i].Min < out[j].Min
		}
		return out[i].Max < out[j].Max
	})

	merged := out[:0]
	for _, r := range out {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}

		last := &merged[len(merged)-1]
		if uint32(r.Min) <= uint32(last.Max)+1 {
			if r.Max > last.Max {
				last.Max = r.Max
			}
			continue
		}

		merged = append(merged, r)
	}

	return merged
}

func normalizeProtos(in []uint32) []uint32 {
	if len(in) == 0 {
		return nil
	}

	out := append([]uint32(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })

	dedup := out[:0]
	var last uint32
	for i, proto := range out {
		if i > 0 && proto == last {
			continue
		}
		last = proto
		dedup = append(dedup, proto)
	}

	return dedup
}

func communicationRuleNormalizedKey(r *CommunicationRule) string {
	return strings.Join([]string{
		"sampler=" + prefixesKey(r.samplerPrefixes),
		"clientAddresses=" + prefixesKey(r.clientPrefixes),
		"serverAddresses=" + prefixesKey(r.serverPrefixes),
		"clientPorts=" + portRangesKey(r.clientPortRanges),
		"serverPorts=" + portRangesKey(r.serverPortRanges),
		"proto=" + protosKey(r.protos),
	}, "|")
}

func prefixesKey(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return "-"
	}

	parts := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ",")
}

func portRangesKey(ranges []PortRange) string {
	if len(ranges) == 0 {
		return "-"
	}

	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.Min == r.Max {
			parts = append(parts, strconv.FormatUint(uint64(r.Min), 10))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Min, r.Max))
		}
	}
	return strings.Join(parts, ",")
}

func protosKey(protos []uint32) string {
	if len(protos) == 0 {
		return "-"
	}

	parts := make([]string, 0, len(protos))
	for _, proto := range protos {
		parts = append(parts, strconv.FormatUint(uint64(proto), 10))
	}
	return strings.Join(parts, ",")
}

func (s *communicationRuleSet) lookup(msg *flowpb.FlowMessage) communicationRuleLookup {
	if s == nil || msg == nil || len(s.rules) == 0 {
		return communicationRuleLookup{}
	}

	src := communicationEndpoint{
		port: msg.SrcPort,
	}
	if addr, ok := netip.AddrFromSlice(msg.SrcAddr); ok {
		src.addr = addr.Unmap()
		src.hasAddr = true
	}

	dst := communicationEndpoint{
		port: msg.DstPort,
	}
	if addr, ok := netip.AddrFromSlice(msg.DstAddr); ok {
		dst.addr = addr.Unmap()
		dst.hasAddr = true
	}

	sampler := netip.Addr{}
	hasSampler := false
	if addr, ok := netip.AddrFromSlice(msg.SamplerAddress); ok {
		sampler = addr.Unmap()
		hasSampler = true
	}

	srcToDstCandidates := s.bestDirectionCandidates(msg, sampler, hasSampler, src, dst, true)
	dstToSrcCandidates := s.bestDirectionCandidates(msg, sampler, hasSampler, dst, src, false)

	if len(srcToDstCandidates) == 0 && len(dstToSrcCandidates) == 0 {
		return communicationRuleLookup{}
	}

	if len(srcToDstCandidates) > 1 {
		return ambiguousCommunicationLookup(srcToDstCandidates)
	}

	if len(dstToSrcCandidates) > 1 {
		return ambiguousCommunicationLookup(dstToSrcCandidates)
	}

	if len(srcToDstCandidates) == 1 && len(dstToSrcCandidates) == 1 {
		cmp := compareCommunicationScores(srcToDstCandidates[0].score, dstToSrcCandidates[0].score)
		if cmp == 0 {
			return ambiguousCommunicationLookup([]communicationRuleCandidate{
				srcToDstCandidates[0],
				dstToSrcCandidates[0],
			})
		}
		if cmp > 0 {
			return matchedCommunicationLookup(srcToDstCandidates[0])
		}
		return matchedCommunicationLookup(dstToSrcCandidates[0])
	}

	if len(srcToDstCandidates) == 1 {
		return matchedCommunicationLookup(srcToDstCandidates[0])
	}

	return matchedCommunicationLookup(dstToSrcCandidates[0])
}

func (s *communicationRuleSet) bestDirectionCandidates(
	msg *flowpb.FlowMessage,
	sampler netip.Addr,
	hasSampler bool,
	client communicationEndpoint,
	server communicationEndpoint,
	srcToDst bool,
) []communicationRuleCandidate {
	var candidateStack [8]uint64
	var tempStack [8]uint64

	candidateBits := bitsetForScratch(s.words, &candidateStack)
	tempBits := bitsetForScratch(s.words, &tempStack)

	bitsetCopy(candidateBits, s.allBits)

	s.applyProtoIndex(candidateBits, msg.Proto, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	s.samplerIndex.apply(candidateBits, sampler, hasSampler, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	s.clientAddrIndex.apply(candidateBits, client.addr, client.hasAddr, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	s.serverAddrIndex.apply(candidateBits, server.addr, server.hasAddr, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	s.applyClientPortIndex(candidateBits, msg.Proto, client.port, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	s.applyServerPortIndex(candidateBits, msg.Proto, server.port, tempBits)
	if bitsetIsZero(candidateBits) {
		return nil
	}

	var best []communicationRuleCandidate
	var bestScore communicationMatchScore

	for wordIndex, word := range candidateBits {
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			ruleIndex := wordIndex*64 + bit
			word &^= uint64(1) << uint(bit)

			if ruleIndex >= len(s.rules) {
				continue
			}

			rule := &s.rules[ruleIndex]
			matched, score := rule.matchDirection(msg, sampler, hasSampler, client, server)
			if !matched {
				continue
			}

			candidate := communicationRuleCandidate{
				rule:     rule,
				score:    score,
				srcToDst: srcToDst,
			}

			if len(best) == 0 {
				best = append(best, candidate)
				bestScore = score
				continue
			}

			cmp := compareCommunicationScores(score, bestScore)
			if cmp > 0 {
				best = best[:0]
				best = append(best, candidate)
				bestScore = score
			} else if cmp == 0 {
				best = append(best, candidate)
			}
		}
	}

	return best
}

func matchedCommunicationLookup(candidate communicationRuleCandidate) communicationRuleLookup {
	return communicationRuleLookup{
		matched:     true,
		srcIsClient: candidate.srcToDst,
		ruleName:    candidate.rule.Name,
		fileName:    candidate.rule.sourceFile,
	}
}

func ambiguousCommunicationLookup(candidates []communicationRuleCandidate) communicationRuleLookup {
	if len(candidates) == 0 {
		return communicationRuleLookup{}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].rule.sourceOrder < candidates[j].rule.sourceOrder
	})

	seen := make(map[string]struct{}, len(candidates))
	names := make([]string, 0, len(candidates))

	for _, candidate := range candidates {
		if _, exists := seen[candidate.rule.Name]; exists {
			continue
		}
		seen[candidate.rule.Name] = struct{}{}
		names = append(names, candidate.rule.Name)
	}

	return communicationRuleLookup{
		ambiguous:      true,
		ruleName:       candidates[0].rule.Name,
		skipCandidates: strings.Join(names, ","),
	}
}

func (r *CommunicationRule) matchDirection(
	msg *flowpb.FlowMessage,
	sampler netip.Addr,
	hasSampler bool,
	client communicationEndpoint,
	server communicationEndpoint,
) (bool, communicationMatchScore) {
	var score communicationMatchScore

	clientSide := len(r.clientPrefixes) > 0 || len(r.clientPortRanges) > 0
	serverSide := len(r.serverPrefixes) > 0 || len(r.serverPortRanges) > 0

	if clientSide && serverSide {
		score.bothSides = 1
	}

	if len(r.protos) > 0 {
		if !containsProto(r.protos, msg.Proto) {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.protoScore = 1000 - len(r.protos)
	}

	if len(r.samplerPrefixes) > 0 {
		if !hasSampler {
			return false, communicationMatchScore{}
		}
		bits, ok := bestPrefixBits(r.samplerPrefixes, sampler)
		if !ok {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.samplerBits = bits
		score.addrScore += bits
	}

	if len(r.clientPrefixes) > 0 {
		if !client.hasAddr {
			return false, communicationMatchScore{}
		}
		bits, ok := bestPrefixBits(r.clientPrefixes, client.addr)
		if !ok {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.addrScore += bits
	}

	if len(r.serverPrefixes) > 0 {
		if !server.hasAddr {
			return false, communicationMatchScore{}
		}
		bits, ok := bestPrefixBits(r.serverPrefixes, server.addr)
		if !ok {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.addrScore += bits
	}

	if len(r.clientPortRanges) > 0 {
		if !isSupportedTransport(msg.Proto) {
			return false, communicationMatchScore{}
		}
		portScore, ok := bestPortScore(r.clientPortRanges, client.port)
		if !ok {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.portScore += portScore
	}

	if len(r.serverPortRanges) > 0 {
		if !isSupportedTransport(msg.Proto) {
			return false, communicationMatchScore{}
		}
		portScore, ok := bestPortScore(r.serverPortRanges, server.port)
		if !ok {
			return false, communicationMatchScore{}
		}
		score.filterCount++
		score.portScore += portScore
	}

	return true, score
}

func containsProto(protos []uint32, proto uint32) bool {
	i := sort.Search(len(protos), func(i int) bool {
		return protos[i] >= proto
	})
	return i < len(protos) && protos[i] == proto
}

func bestPrefixBits(prefixes []netip.Prefix, addr netip.Addr) (int, bool) {
	if !addr.IsValid() {
		return 0, false
	}
	addr = addr.Unmap()

	best := -1
	for _, prefix := range prefixes {
		if prefix.Contains(addr) && prefix.Bits() > best {
			best = prefix.Bits()
		}
	}

	if best < 0 {
		return 0, false
	}

	return best, true
}

func bestPortScore(ranges []PortRange, port uint32) (int, bool) {
	if port == 0 || port > 65535 {
		return 0, false
	}

	p := uint16(port)
	best := -1

	for _, r := range ranges {
		if p < r.Min || p > r.Max {
			continue
		}

		width := int(r.Max) - int(r.Min) + 1
		score := 65537 - width
		if score > best {
			best = score
		}
	}

	if best < 0 {
		return 0, false
	}

	return best, true
}

func compareCommunicationScores(a, b communicationMatchScore) int {
	if a.bothSides != b.bothSides {
		return compareInt(a.bothSides, b.bothSides)
	}
	if a.addrScore != b.addrScore {
		return compareInt(a.addrScore, b.addrScore)
	}
	if a.portScore != b.portScore {
		return compareInt(a.portScore, b.portScore)
	}
	if a.protoScore != b.protoScore {
		return compareInt(a.protoScore, b.protoScore)
	}
	if a.filterCount != b.filterCount {
		return compareInt(a.filterCount, b.filterCount)
	}
	if a.samplerBits != b.samplerBits {
		return compareInt(a.samplerBits, b.samplerBits)
	}
	return 0
}

func compareInt(a, b int) int {
	if a > b {
		return 1
	}
	if a < b {
		return -1
	}
	return 0
}
