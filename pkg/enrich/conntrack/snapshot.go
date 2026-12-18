package conntrack

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

const (
	snapMagicV2 = "GF2CT002"
	snapMagicV3 = "GF2CT003"
	snapMagic   = snapMagicV3

	snapshotMaxStringLen = 1024 * 1024
)

type snapHeader struct {
	SavedAtUnix int64    `json:"saved_at_unix"`
	KeyDefHash  uint64   `json:"key_def_hash"`
	GroupNames  []string `json:"group_names"`
}

func (s *Stage) keyDefinitionFingerprint() uint64 {
	b, _ := json.Marshal(s.cfg.KeyDefinition)
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

func writeSnapshotString(w *bufio.Writer, value string) error {
	if len(value) > snapshotMaxStringLen {
		return fmt.Errorf("snapshot string too large: %d bytes", len(value))
	}

	if err := binary.Write(w, binary.LittleEndian, uint32(len(value))); err != nil {
		return err
	}

	if len(value) == 0 {
		return nil
	}

	_, err := w.WriteString(value)
	return err
}

func readSnapshotString(r *bufio.Reader) (string, error) {
	var length uint32

	if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
		return "", err
	}

	if length == 0 {
		return "", nil
	}

	if length > snapshotMaxStringLen {
		return "", fmt.Errorf("snapshot string too large: %d bytes", length)
	}

	buf := make([]byte, int(length))
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}

	return string(buf), nil
}

func (s *Stage) saveSnapshot() error {
	if s.cfg.StateFile == "" {
		return nil
	}

	start := time.Now()

	if err := os.MkdirAll(filepath.Dir(s.cfg.StateFile), 0o755); err != nil {
		return err
	}

	tmpPath := s.cfg.StateFile + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	bw := bufio.NewWriterSize(f, 256*1024)

	groupNames := make([]string, len(s.cfg.Scheduling))
	for i := range s.cfg.Scheduling {
		groupNames[i] = s.cfg.Scheduling[i].Name
	}

	hdrBytes, _ := json.Marshal(snapHeader{
		SavedAtUnix: time.Now().Unix(),
		KeyDefHash:  s.keyDefinitionFingerprint(),
		GroupNames:  groupNames,
	})

	if _, err := bw.WriteString(snapMagic); err != nil {
		_ = f.Close()
		return err
	}

	if err := binary.Write(bw, binary.LittleEndian, uint32(len(hdrBytes))); err != nil {
		_ = f.Close()
		return err
	}

	if _, err := bw.Write(hdrBytes); err != nil {
		_ = f.Close()
		return err
	}

	var recBuf [96]byte
	var count uint64

	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()

		for k, st := range sh.longTerm {
			copy(recBuf[0:16], k[:])

			binary.LittleEndian.PutUint64(recBuf[16:24], st.LastBytesAB)
			binary.LittleEndian.PutUint64(recBuf[24:32], st.LastBytesBA)
			binary.LittleEndian.PutUint64(recBuf[32:40], st.LastPacketsAB)
			binary.LittleEndian.PutUint64(recBuf[40:48], st.LastPacketsBA)

			binary.LittleEndian.PutUint64(recBuf[48:56], st.LastStartNsAB)
			binary.LittleEndian.PutUint64(recBuf[56:64], st.LastEndNsAB)
			binary.LittleEndian.PutUint64(recBuf[64:72], st.LastStartNsBA)
			binary.LittleEndian.PutUint64(recBuf[72:80], st.LastEndNsBA)

			binary.LittleEndian.PutUint32(recBuf[80:84], st.LastSeenSec)
			binary.LittleEndian.PutUint32(recBuf[84:88], st.ExpirySec)
			binary.LittleEndian.PutUint32(recBuf[88:92], st.NextHbSec)
			binary.LittleEndian.PutUint16(recBuf[92:94], st.GroupIdx)
			recBuf[94] = st.Flags
			recBuf[95] = st.SwapMethod

			if _, err := bw.Write(recBuf[:]); err != nil {
				sh.mu.Unlock()
				_ = f.Close()
				return err
			}

			if err := writeSnapshotString(bw, st.CommunicationRuleName); err != nil {
				sh.mu.Unlock()
				_ = f.Close()
				return err
			}

			if err := writeSnapshotString(bw, st.CommunicationRuleSkipCandidates); err != nil {
				sh.mu.Unlock()
				_ = f.Close()
				return err
			}

			count++
		}

		sh.mu.Unlock()
	}

	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, s.cfg.StateFile); err != nil {
		return err
	}

	s.metrics.StateOps.WithLabelValues("save", "success").Inc()

	slog.Info("conntrack: state snapshot saved",
		slog.String("file", s.cfg.StateFile),
		slog.String("version", snapMagic),
		slog.Uint64("connections", count),
		slog.Duration("duration", time.Since(start)),
	)

	return nil
}

func (s *Stage) loadSnapshot() error {
	if s.cfg.StateFile == "" {
		return nil
	}

	f, err := os.Open(s.cfg.StateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 256*1024)

	var magic [8]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return err
	}

	magicString := string(magic[:])

	var hasCommunicationRuleStrings bool

	switch magicString {
	case snapMagicV2:
		hasCommunicationRuleStrings = false
	case snapMagicV3:
		hasCommunicationRuleStrings = true
	default:
		s.metrics.StateOps.WithLabelValues("load", "ignored_incompatible_magic").Inc()

		slog.Warn("conntrack: ignoring incompatible state snapshot",
			slog.String("file", s.cfg.StateFile),
			slog.String("magic", magicString),
			slog.String("expected_magic", snapMagicV2+" or "+snapMagicV3),
		)

		return nil
	}

	var hdrLen uint32
	if err := binary.Read(br, binary.LittleEndian, &hdrLen); err != nil {
		return err
	}

	hdrBuf := make([]byte, hdrLen)
	if _, err := io.ReadFull(br, hdrBuf); err != nil {
		return err
	}

	var hdr snapHeader
	if err := json.Unmarshal(hdrBuf, &hdr); err != nil {
		return err
	}

	if hdr.KeyDefHash != s.keyDefinitionFingerprint() {
		s.metrics.StateOps.WithLabelValues("load", "ignored_key_definition_changed").Inc()

		slog.Warn("conntrack: ignoring state snapshot because keyDefinition changed",
			slog.String("file", s.cfg.StateFile),
			slog.String("version", magicString),
		)

		return nil
	}

	groupMap := make(map[uint16]uint16, len(hdr.GroupNames))
	defaultIdx := uint16(len(s.cfg.Scheduling) - 1)

	for oldIdx, name := range hdr.GroupNames {
		mapped := defaultIdx
		for newIdx := range s.cfg.Scheduling {
			if s.cfg.Scheduling[newIdx].Name == name {
				mapped = uint16(newIdx)
				break
			}
		}
		groupMap[uint16(oldIdx)] = mapped
	}

	nowSec := uint32(time.Now().Unix())

	var recBuf [96]byte
	var loaded uint64
	var expired uint64

	for {
		_, err := io.ReadFull(br, recBuf[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		var communicationRuleName string
		var communicationRuleSkipCandidates string

		if hasCommunicationRuleStrings {
			communicationRuleName, err = readSnapshotString(br)
			if err != nil {
				return err
			}

			communicationRuleSkipCandidates, err = readSnapshotString(br)
			if err != nil {
				return err
			}
		}

		exp := binary.LittleEndian.Uint32(recBuf[84:88])
		if exp <= nowSec {
			expired++
			continue
		}

		var k CanonicalKey
		copy(k[:], recBuf[0:16])

		oldGrp := binary.LittleEndian.Uint16(recBuf[92:94])
		newGrp, ok := groupMap[oldGrp]
		if !ok {
			newGrp = defaultIdx
		}

		st := LongTermState{
			LastBytesAB:   binary.LittleEndian.Uint64(recBuf[16:24]),
			LastBytesBA:   binary.LittleEndian.Uint64(recBuf[24:32]),
			LastPacketsAB: binary.LittleEndian.Uint64(recBuf[32:40]),
			LastPacketsBA: binary.LittleEndian.Uint64(recBuf[40:48]),

			LastStartNsAB: binary.LittleEndian.Uint64(recBuf[48:56]),
			LastEndNsAB:   binary.LittleEndian.Uint64(recBuf[56:64]),
			LastStartNsBA: binary.LittleEndian.Uint64(recBuf[64:72]),
			LastEndNsBA:   binary.LittleEndian.Uint64(recBuf[72:80]),

			LastSeenSec: binary.LittleEndian.Uint32(recBuf[80:84]),
			ExpirySec:   exp,
			NextHbSec:   binary.LittleEndian.Uint32(recBuf[88:92]),
			GroupIdx:    newGrp,
			Flags:       recBuf[94],
			SwapMethod:  recBuf[95],

			CommunicationRuleName:           communicationRuleName,
			CommunicationRuleSkipCandidates: communicationRuleSkipCandidates,
		}

		hLo := binary.BigEndian.Uint64(k[8:16])
		sh := &s.shards[hLo%uint64(len(s.shards))]
		sh.longTerm[k] = st

		if (st.Flags & flagTerminating) != 0 {
			s.groupTerminatingCounts[newGrp].Add(1)
		} else {
			s.groupActiveCounts[newGrp].Add(1)
		}

		loaded++
	}

	s.metrics.StateOps.WithLabelValues("load", "success").Inc()

	if expired > 0 {
		s.metrics.StateOps.WithLabelValues("load", "expired_skipped").Add(float64(expired))
	}

	slog.Info("conntrack: state snapshot restored",
		slog.String("file", s.cfg.StateFile),
		slog.String("version", magicString),
		slog.Uint64("loaded", loaded),
		slog.Uint64("expired_skipped", expired),
	)

	return nil
}
