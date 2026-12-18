package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

func validateTombstones(names []string) error {
	if len(names) > maxEntries {
		return errors.New("collection has too many tombstones")
	}
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
		if clean != name || clean == "." || strings.HasPrefix(clean, "../") || filepath.IsAbs(clean) {
			return fmt.Errorf("unsafe tombstone path: %q", name)
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate tombstone path: %q", name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

const (
	streamV3Magic              = "PVLT0003"
	streamV3CommitMagic        = "PVLCMT03"
	streamV3CommitSealMagic    = "PVLSEAL3"
	streamV3FooterSize         = 40
	streamV3CommitSealSize     = 16
	streamV3CommitRecordSize   = streamV3FooterSize + streamV3CommitSealSize
	streamV3KeyMarker          = "KEYWRP01"
	streamV3CoreSize           = 8 + 8 + saltSize + 8
	streamV3KeySlotSize        = 8 + nonceSize + 32 + 16
	streamV3KeySlots           = 2
	streamV3WrappedSize        = streamV3CoreSize + streamV3KeySlots*streamV3KeySlotSize
	streamV3CheckpointInterval = 32
)

type streamV3Manifest struct {
	IndexMode          string   `json:"index_mode,omitempty"`
	IntegrityMode      string   `json:"integrity_mode,omitempty"`
	Sequence           uint64   `json:"sequence"`
	PreviousCommit     int64    `json:"previous_commit,omitempty"`
	PreviousCommitHash string   `json:"previous_commit_hash,omitempty"`
	TransactionDigest  string   `json:"transaction_digest,omitempty"`
	Entries            []Entry  `json:"entries"`
	Upserts            []Entry  `json:"upserts,omitempty"`
	Deletes            []string `json:"deletes,omitempty"`
	Tombstones         []string `json:"tombstones,omitempty"`
	Tags               []Tag    `json:"tags,omitempty"`
}

type streamV3Commit struct {
	IndexOffset, IndexLength int64
	Sequence                 uint64
	PreviousOffset           int64
	FooterOffset             int64
	HeaderSize               int64
	FooterSize               int64
	Footer                   [streamV3FooterSize]byte
}

type streamV3KeySlot struct {
	Index      int
	Generation uint64
	DEK        []byte
}

func streamV3CommitSeal(footer []byte) []byte {
	seal := make([]byte, streamV3CommitSealSize)
	copy(seal[:8], streamV3CommitSealMagic)
	sum := sha256.Sum256(footer)
	copy(seal[8:], sum[:streamV3CommitSealSize-8])
	return seal
}

func validStreamV3CommitSeal(footer, seal []byte) bool {
	if len(footer) != streamV3FooterSize || len(seal) != streamV3CommitSealSize || string(seal[:8]) != streamV3CommitSealMagic {
		return false
	}
	sum := sha256.Sum256(footer)
	return subtle.ConstantTimeCompare(seal[8:], sum[:streamV3CommitSealSize-8]) == 1
}

func newStreamV3Cipher(password string) ([]byte, cipher.AEAD, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	return newStreamV3HeaderWithDEK(password, dek)
}

func newStreamV3HeaderWithDEK(password string, dek []byte) ([]byte, cipher.AEAD, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	core := append([]byte(streamV3Magic), streamV3KeyMarker...)
	core = append(core, salt...)
	var rounds [8]byte
	binary.BigEndian.PutUint64(rounds[:], iterations)
	core = append(core, rounds[:]...)
	kekAEAD, err := streamAEAD(password, salt, iterations)
	if err != nil {
		return nil, nil, err
	}
	header := make([]byte, streamV3WrappedSize)
	copy(header, core)
	if err := writeStreamV3KeySlot(header, 0, 1, dek, kekAEAD); err != nil {
		return nil, nil, err
	}
	aead, err := aeadFromKey(dek)
	return header, aead, err
}

func legacyStreamV3DEK(header []byte, password string) ([]byte, error) {
	salt, rounds, err := streamV3KDFParams(header)
	if err != nil {
		return nil, err
	}
	return deriveKey([]byte(password), salt, rounds), nil
}

func isWrappedStreamV3Header(header []byte) bool {
	return len(header) >= streamV3CoreSize && string(header[:8]) == streamV3Magic && string(header[8:16]) == streamV3KeyMarker
}

func streamV3HeaderSizeFor(header []byte) int64 {
	if isWrappedStreamV3Header(header) {
		return streamV3WrappedSize
	}
	return streamHeaderSize
}

func streamV3IndexAAD(header []byte) []byte {
	if isWrappedStreamV3Header(header) {
		return header[:streamV3CoreSize]
	}
	return header
}

func aeadFromKey(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func streamV3KDFParams(header []byte) (salt []byte, rounds int, err error) {
	if isWrappedStreamV3Header(header) {
		salt = header[16 : 16+saltSize]
		rounds = int(binary.BigEndian.Uint64(header[16+saltSize : streamV3CoreSize]))
	} else if len(header) >= streamHeaderSize && string(header[:8]) == streamV3Magic {
		salt = header[8 : 8+saltSize]
		rounds = int(binary.BigEndian.Uint64(header[8+saltSize : streamHeaderSize]))
	} else {
		return nil, 0, errors.New("invalid PVLT0003 header")
	}
	if rounds < 10000 || rounds > 2_000_000 {
		return nil, 0, errors.New("invalid key derivation parameters")
	}
	return salt, rounds, nil
}

func openStreamV3Header(header []byte, password string) (cipher.AEAD, streamV3KeySlot, error) {
	if !isWrappedStreamV3Header(header) {
		salt, rounds, err := streamV3KDFParams(header)
		if err != nil {
			return nil, streamV3KeySlot{}, err
		}
		aead, err := streamAEAD(password, salt, rounds)
		return aead, streamV3KeySlot{}, err
	}
	if len(header) < streamV3WrappedSize {
		return nil, streamV3KeySlot{}, errors.New("truncated PVLT0003 key envelope")
	}
	salt, rounds, err := streamV3KDFParams(header)
	if err != nil {
		return nil, streamV3KeySlot{}, err
	}
	kekAEAD, err := streamAEAD(password, salt, rounds)
	if err != nil {
		return nil, streamV3KeySlot{}, err
	}
	var selected streamV3KeySlot
	for slot := 0; slot < streamV3KeySlots; slot++ {
		offset := streamV3CoreSize + slot*streamV3KeySlotSize
		generation := binary.BigEndian.Uint64(header[offset : offset+8])
		if generation == 0 {
			continue
		}
		dek, err := kekAEAD.Open(nil, header[offset+8:offset+8+nonceSize], header[offset+8+nonceSize:offset+streamV3KeySlotSize], header[:streamV3CoreSize])
		if err != nil || len(dek) != 32 {
			continue
		}
		if generation > selected.Generation {
			selected = streamV3KeySlot{Index: slot, Generation: generation, DEK: dek}
		}
	}
	if selected.Generation == 0 {
		return nil, streamV3KeySlot{}, errors.New("decryption failed (wrong key or damaged collection)")
	}
	aead, err := aeadFromKey(selected.DEK)
	return aead, selected, err
}

func writeStreamV3KeySlot(header []byte, slot int, generation uint64, dek []byte, kekAEAD cipher.AEAD) error {
	if slot < 0 || slot >= streamV3KeySlots || generation == 0 || len(header) < streamV3WrappedSize || len(dek) != 32 {
		return errors.New("invalid PVLT0003 key slot")
	}
	offset := streamV3CoreSize + slot*streamV3KeySlotSize
	var gen [8]byte
	binary.BigEndian.PutUint64(gen[:], generation)
	copy(header[offset:offset+8], gen[:])
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	copy(header[offset+8:offset+8+nonceSize], nonce)
	sealed := kekAEAD.Seal(nil, nonce, dek, header[:streamV3CoreSize])
	copy(header[offset+8+nonceSize:offset+streamV3KeySlotSize], sealed)
	return nil
}

func rewrapStreamV3Key(path, currentPassword, newPassword string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	header := make([]byte, streamV3WrappedSize)
	if _, err := file.ReadAt(header, 0); err != nil {
		return err
	}
	if !isWrappedStreamV3Header(header) {
		return errors.New("PVLT0003 collection must use a wrapped DEK before password changes")
	}
	aead, selected, err := openStreamV3Header(header, currentPassword)
	if err != nil {
		return err
	}
	_ = aead
	salt, rounds, err := streamV3KDFParams(header)
	if err != nil {
		return err
	}
	kekAEAD, err := streamAEAD(newPassword, salt, rounds)
	if err != nil {
		return err
	}
	maxGeneration := selected.Generation
	for slot := 0; slot < streamV3KeySlots; slot++ {
		offset := streamV3CoreSize + slot*streamV3KeySlotSize
		if generation := binary.BigEndian.Uint64(header[offset : offset+8]); generation > maxGeneration {
			maxGeneration = generation
		}
	}
	if maxGeneration == ^uint64(0) {
		return errors.New("PVLT0003 key-slot generation is exhausted or damaged")
	}
	target := 1 - selected.Index
	if err := writeStreamV3KeySlot(header, target, maxGeneration+1, selected.DEK, kekAEAD); err != nil {
		return err
	}
	targetOffset := int64(streamV3CoreSize + target*streamV3KeySlotSize)
	if _, err := file.WriteAt(header[streamV3CoreSize+target*streamV3KeySlotSize:streamV3CoreSize+(target+1)*streamV3KeySlotSize], targetOffset); err != nil {
		return err
	}
	reachFaultInjectionPoint("keyslot.new-write")
	if err := file.Sync(); err != nil {
		return err
	}
	reachFaultInjectionPoint("keyslot.new-sync")
	zeroSlot := make([]byte, streamV3KeySlotSize)
	for slot := 0; slot < streamV3KeySlots; slot++ {
		if slot == target {
			continue
		}
		offset := int64(streamV3CoreSize + slot*streamV3KeySlotSize)
		if _, err := file.WriteAt(zeroSlot, offset); err != nil {
			return err
		}
	}
	reachFaultInjectionPoint("keyslot.old-clear")
	if err := file.Sync(); err != nil {
		return err
	}
	reachFaultInjectionPoint("keyslot.old-clear-sync")
	return nil
}

func readStreamV3IndexFile(file *os.File, password string) ([]byte, cipher.AEAD, []Entry, []Tag, streamV3Commit, error) {
	var zero streamV3Commit
	info, err := file.Stat()
	if err != nil {
		return nil, nil, nil, nil, zero, err
	}
	if info.Size() < streamHeaderSize+streamV3FooterSize {
		return nil, nil, nil, nil, zero, errors.New("not a supported PVLT0003 collection")
	}
	var first [streamV3CoreSize]byte
	if _, err := file.ReadAt(first[:8], 0); err != nil {
		return nil, nil, nil, nil, zero, err
	}
	if string(first[:8]) != streamV3Magic {
		return nil, nil, nil, nil, zero, errors.New("not a supported PVLT0003 collection")
	}
	headerSize := int64(streamHeaderSize)
	if info.Size() >= streamV3CoreSize {
		if _, err := file.ReadAt(first[8:], 8); err != nil && err != io.EOF {
			return nil, nil, nil, nil, zero, err
		}
		if string(first[8:16]) == streamV3KeyMarker {
			headerSize = streamV3WrappedSize
		}
	}
	if info.Size() < headerSize+streamV3FooterSize {
		return nil, nil, nil, nil, zero, errors.New("not a supported PVLT0003 collection")
	}
	header := make([]byte, headerSize)
	if _, err := file.ReadAt(header, 0); err != nil {
		return nil, nil, nil, nil, zero, err
	}
	aead, _, err := openStreamV3Header(header, password)
	if err != nil {
		return nil, nil, nil, nil, zero, err
	}
	commit, entries, tags, err := findLatestStreamV3Commit(file, info.Size(), header, aead, headerSize)
	if err != nil {
		return nil, nil, nil, nil, zero, err
	}
	return header, aead, entries, tags, commit, nil
}

func readStreamV3IndexWithSessionKey(file *os.File, sessionHeader []byte, sessionAEAD cipher.AEAD) ([]byte, cipher.AEAD, []Entry, []Tag, streamV3Commit, error) {
	var zero streamV3Commit
	if sessionAEAD == nil || (len(sessionHeader) != streamHeaderSize && len(sessionHeader) != streamV3WrappedSize) {
		return nil, nil, nil, nil, zero, errors.New("invalid PVLT0003 session key context")
	}
	info, err := file.Stat()
	if err != nil {
		return nil, nil, nil, nil, zero, err
	}
	if info.Size() < int64(len(sessionHeader))+streamV3FooterSize {
		return nil, nil, nil, nil, zero, errors.New("not a supported PVLT0003 collection")
	}
	header := make([]byte, len(sessionHeader))
	if _, err := file.ReadAt(header, 0); err != nil {
		return nil, nil, nil, nil, zero, err
	}
	if string(header[:8]) != streamV3Magic {
		return nil, nil, nil, nil, zero, errors.New("open session key belongs to a different PVLT0003 collection")
	}
	sameKeyCore := false
	if isWrappedStreamV3Header(header) && isWrappedStreamV3Header(sessionHeader) {
		sameKeyCore = bytes.Equal(header[:streamV3CoreSize], sessionHeader[:streamV3CoreSize])
	} else if len(sessionHeader) == streamHeaderSize && len(header) == streamHeaderSize &&
		(string(sessionHeader[:8]) == streamMagic || string(sessionHeader[:8]) == streamV3Magic) {
		sameKeyCore = bytes.Equal(header[8:], sessionHeader[8:])
	} else {
		sameKeyCore = bytes.Equal(header, sessionHeader)
	}
	if !sameKeyCore {
		return nil, nil, nil, nil, zero, errors.New("PVLT0003 header changed since the session was opened")
	}
	commit, entries, tags, err := findLatestStreamV3Commit(file, info.Size(), header, sessionAEAD, int64(len(header)))
	if err != nil {
		return nil, nil, nil, nil, zero, err
	}
	return header, sessionAEAD, entries, tags, commit, nil
}

func findLatestStreamV3Commit(file *os.File, fileSize int64, header []byte, aead cipher.AEAD, headerSize int64) (streamV3Commit, []Entry, []Tag, error) {
	// The normal case is a complete commit at EOF. Probe both supported footer
	// sizes directly so opening a large container does not have to search its
	// encrypted payload for a footer marker. Keep the backwards scan below as
	// recovery for interrupted appends and malformed tails.
	for _, footerOffset := range []int64{fileSize - streamV3CommitRecordSize, fileSize - streamV3FooterSize} {
		if footerOffset < headerSize {
			continue
		}
		commit, entries, tags, ok := readStreamV3CommitAt(file, fileSize, footerOffset, header, aead, headerSize)
		if ok && commit.FooterOffset+commit.FooterSize == fileSize {
			return commit, entries, tags, nil
		}
	}
	var invalidCompleteCommit bool
	const scanChunk = 64 << 10
	for end := fileSize; end > headerSize; {
		start := end - scanChunk
		if start < headerSize {
			start = headerSize
		}
		buf := make([]byte, end-start)
		n, err := file.ReadAt(buf, start)
		if err != nil && err != io.EOF {
			return streamV3Commit{}, nil, nil, err
		}
		buf = buf[:n]
		for i := len(buf) - len(streamV3CommitSealMagic); i >= 0; i-- {
			if string(buf[i:i+len(streamV3CommitSealMagic)]) != streamV3CommitSealMagic {
				continue
			}
			footerOffset := start + int64(i) - streamV3FooterSize
			if footerOffset < headerSize {
				continue
			}
			var footer [streamV3FooterSize]byte
			if _, err := file.ReadAt(footer[:8], footerOffset); err != nil || string(footer[:8]) != streamV3CommitMagic {
				invalidCompleteCommit = true
			} else if _, _, _, ok := readStreamV3CommitAt(file, fileSize, footerOffset, header, aead, headerSize); !ok {
				invalidCompleteCommit = true
			}
		}
		for i := len(buf) - len(streamV3CommitMagic); i >= 0; i-- {
			if string(buf[i:i+8]) != streamV3CommitMagic {
				continue
			}
			candidateOffset := start + int64(i)
			commit, entries, tags, ok := readStreamV3CommitAt(file, fileSize, candidateOffset, header, aead, headerSize)
			if ok {
				if invalidCompleteCommit {
					return streamV3Commit{}, nil, nil, errors.New("corrupt PVLT0003 commit follows the last valid snapshot")
				}
				return commit, entries, tags, nil
			}
			if isCompleteStreamV3Footer(file, fileSize, candidateOffset, header, aead, headerSize) {
				invalidCompleteCommit = true
			}
		}
		if start == headerSize {
			break
		}
		end = start + int64(len(streamV3CommitMagic)-1)
	}
	if invalidCompleteCommit {
		return streamV3Commit{}, nil, nil, errors.New("corrupt PVLT0003 commit found")
	}
	return streamV3Commit{}, nil, nil, errors.New("no valid PVLT0003 commit found")
}

func isCompleteStreamV3Footer(file *os.File, fileSize, offset int64, header []byte, aead cipher.AEAD, headerSize int64) bool {
	if offset < headerSize || offset > fileSize-streamV3FooterSize {
		return false
	}
	var footer [streamV3FooterSize]byte
	if _, err := file.ReadAt(footer[:], offset); err != nil || string(footer[:8]) != streamV3CommitMagic {
		return false
	}
	indexOffset := int64(binary.BigEndian.Uint64(footer[8:16]))
	indexLength := int64(binary.BigEndian.Uint64(footer[16:24]))
	sequence := binary.BigEndian.Uint64(footer[24:32])
	if sequence == 0 || indexOffset < headerSize || indexOffset > offset || indexLength < int64(nonceSize+aead.Overhead()) || indexLength > int64(maxIndexSize+nonceSize+aead.Overhead()) || indexLength != offset-indexOffset {
		return false
	}
	var seal [streamV3CommitSealSize]byte
	sealedCommit := false
	sealMarkerPresent := false
	if offset+streamV3CommitRecordSize <= fileSize {
		if _, err := file.ReadAt(seal[:], offset+streamV3FooterSize); err == nil {
			sealMarkerPresent = string(seal[:8]) == streamV3CommitSealMagic
			sealedCommit = validStreamV3CommitSeal(footer[:], seal[:])
		}
	}
	if sealMarkerPresent {
		return true
	}
	index := make([]byte, indexLength)
	if _, err := file.ReadAt(index, indexOffset); err != nil {
		return false
	}
	plain, err := aead.Open(nil, index[:nonceSize], index[nonceSize:], streamV3IndexAAD(header))
	if err != nil {
		return false
	}
	var manifest streamV3Manifest
	if json.Unmarshal(plain, &manifest) != nil {
		return false
	}
	// A new-format footer is committed only after its seal has been synced.
	return manifest.IntegrityMode != "records" || sealedCommit
}

func readStreamV3CommitAt(file *os.File, fileSize, footerOffset int64, header []byte, aead cipher.AEAD, headerSize int64) (streamV3Commit, []Entry, []Tag, bool) {
	return readStreamV3CommitAtDepth(file, fileSize, footerOffset, header, aead, headerSize, 0)
}

func readStreamV3CommitAtDepth(file *os.File, fileSize, footerOffset int64, header []byte, aead cipher.AEAD, headerSize int64, depth int) (streamV3Commit, []Entry, []Tag, bool) {
	return readStreamV3CommitWithManifestAtDepth(file, fileSize, footerOffset, header, aead, headerSize, depth, nil)
}

func readStreamV3CommitWithManifestAt(file *os.File, fileSize, footerOffset int64, header []byte, aead cipher.AEAD, headerSize int64) (streamV3Commit, []Entry, []Tag, streamV3Manifest, bool) {
	var manifest streamV3Manifest
	commit, entries, tags, ok := readStreamV3CommitWithManifestAtDepth(file, fileSize, footerOffset, header, aead, headerSize, 0, &manifest)
	return commit, entries, tags, manifest, ok
}

func readStreamV3CommitWithManifestAtDepth(file *os.File, fileSize, footerOffset int64, header []byte, aead cipher.AEAD, headerSize int64, depth int, manifestOutput *streamV3Manifest) (streamV3Commit, []Entry, []Tag, bool) {
	var commit streamV3Commit
	var rootManifest streamV3Manifest
	byName := make(map[string]Entry)
	if !readStreamV3CommitIntoMap(file, fileSize, footerOffset, header, aead, headerSize, depth, &rootManifest, &byName, &commit) {
		return streamV3Commit{}, nil, nil, false
	}
	entries := make([]Entry, 0, len(byName))
	for _, entry := range byName {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	if manifestOutput != nil {
		*manifestOutput = rootManifest
	}
	return commit, entries, makeTagCatalog(rootManifest.Tags, tagsFromEntries(entries)), true
}

func readStreamV3CommitIntoMap(file *os.File, fileSize, footerOffset int64, header []byte, aead cipher.AEAD, headerSize int64, depth int, rootManifest *streamV3Manifest, byName *map[string]Entry, commitOutput *streamV3Commit) bool {
	var commit streamV3Commit
	if depth > streamV3CheckpointInterval {
		return false
	}
	if footerOffset < headerSize || footerOffset+streamV3FooterSize > fileSize {
		return false
	}
	if _, err := file.ReadAt(commit.Footer[:], footerOffset); err != nil {
		return false
	}
	if string(commit.Footer[:8]) != streamV3CommitMagic {
		return false
	}
	commit.IndexOffset = int64(binary.BigEndian.Uint64(commit.Footer[8:16]))
	commit.IndexLength = int64(binary.BigEndian.Uint64(commit.Footer[16:24]))
	commit.Sequence = binary.BigEndian.Uint64(commit.Footer[24:32])
	commit.PreviousOffset = int64(binary.BigEndian.Uint64(commit.Footer[32:40]))
	commit.FooterOffset = footerOffset
	commit.HeaderSize = headerSize
	commit.FooterSize = streamV3FooterSize
	if footerOffset+streamV3CommitRecordSize <= fileSize {
		var seal [streamV3CommitSealSize]byte
		if _, err := file.ReadAt(seal[:], footerOffset+streamV3FooterSize); err == nil && validStreamV3CommitSeal(commit.Footer[:], seal[:]) {
			commit.FooterSize = streamV3CommitRecordSize
		}
	}
	maxIndex := int64(maxIndexSize + nonceSize + aead.Overhead())
	if commit.Sequence == 0 || commit.IndexOffset < headerSize || commit.IndexOffset > footerOffset || commit.IndexLength < int64(nonceSize+aead.Overhead()) || commit.IndexLength > maxIndex || commit.IndexLength != footerOffset-commit.IndexOffset {
		return false
	}
	index := make([]byte, commit.IndexLength)
	if _, err := file.ReadAt(index, commit.IndexOffset); err != nil {
		return false
	}
	plain, err := aead.Open(nil, index[:nonceSize], index[nonceSize:], streamV3IndexAAD(header))
	if err != nil {
		return false
	}
	var manifest streamV3Manifest
	if err := json.Unmarshal(plain, &manifest); err != nil {
		return false
	}
	if err := validateTombstones(manifest.Tombstones); err != nil {
		return false
	}
	if manifest.Sequence != commit.Sequence || manifest.PreviousCommit != commit.PreviousOffset {
		return false
	}
	if commit.Sequence == 1 {
		if commit.PreviousOffset != 0 || manifest.PreviousCommitHash != "" {
			return false
		}
	} else {
		if commit.PreviousOffset < headerSize || commit.PreviousOffset > footerOffset-streamV3FooterSize {
			return false
		}
		var previous [streamV3FooterSize]byte
		if _, err := file.ReadAt(previous[:], commit.PreviousOffset); err != nil || string(previous[:8]) != streamV3CommitMagic {
			return false
		}
		previousHash := sha256.Sum256(previous[:])
		if binary.BigEndian.Uint64(previous[24:32])+1 != commit.Sequence || manifest.PreviousCommitHash != hex.EncodeToString(previousHash[:]) {
			return false
		}
	}
	if manifest.IntegrityMode != "" && manifest.IntegrityMode != "records" {
		return false
	}
	if manifest.IntegrityMode == "records" {
		if manifest.TransactionDigest != "" || commit.FooterSize != streamV3CommitRecordSize {
			return false
		}
	}
	switch manifest.IndexMode {
	case "", "snapshot": // Empty mode is the original PVLT0003 full-index format.
		if len(manifest.Upserts) != 0 || len(manifest.Deletes) != 0 {
			return false
		}
		if err := validateEntryCount(len(manifest.Entries)); err != nil {
			return false
		}
		if err := validateStreamEntriesFrom(manifest.Entries, commit.IndexOffset, headerSize); err != nil {
			return false
		}
		clear(*byName)
		for _, entry := range manifest.Entries {
			(*byName)[entry.Name] = entry
		}
	case "delta":
		if commit.Sequence == 1 || len(manifest.Entries) != 0 || len(manifest.Upserts) > maxEntries || len(manifest.Deletes) > maxEntries {
			return false
		}
		if err := validateTombstones(manifest.Deletes); err != nil {
			return false
		}
		if !readStreamV3CommitIntoMap(file, fileSize, commit.PreviousOffset, header, aead, headerSize, depth+1, nil, byName, nil) {
			return false
		}
		upsertNames := make(map[string]struct{}, len(manifest.Upserts))
		for _, entry := range manifest.Upserts {
			if _, exists := upsertNames[entry.Name]; exists {
				return false
			}
			upsertNames[entry.Name] = struct{}{}
		}
		for _, name := range manifest.Deletes {
			if _, exists := (*byName)[name]; !exists {
				return false
			}
			delete(*byName, name)
		}
		for _, entry := range manifest.Upserts {
			(*byName)[entry.Name] = entry
		}
		if err := validateEntryCount(len(*byName)); err != nil {
			return false
		}
		entries := make([]Entry, 0, len(*byName))
		for _, entry := range *byName {
			entries = append(entries, entry)
		}
		if err := validateStreamEntriesFrom(entries, commit.IndexOffset, headerSize); err != nil {
			return false
		}
	default:
		return false
	}
	if rootManifest != nil {
		*rootManifest = manifest
	}
	if commitOutput != nil {
		*commitOutput = commit
	}
	return true
}

func appendStreamV3Transaction(path, password string, entries []Entry, tags []Tag, sources map[string]io.Reader) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	header, aead, oldEntries, _, previous, err := readStreamV3IndexFile(file, password)
	if err != nil {
		return err
	}
	end := previous.FooterOffset + previous.FooterSize
	if err := file.Truncate(end); err != nil {
		return err
	}
	if _, err := file.Seek(end, io.SeekStart); err != nil {
		return err
	}
	oldByName := make(map[string]Entry, len(oldEntries))
	for _, entry := range oldEntries {
		oldByName[entry.Name] = entry
	}
	return appendStreamV3Contents(file, header, aead, oldByName, entries, tags, sources, previous)
}

func upgradeStreamV2ToV3(path, password string) error {
	oldHeader, oldAEAD, entries, tags, err := readStreamIndex(path, password)
	if err != nil {
		return err
	}
	if len(oldHeader) < 8 || string(oldHeader[:8]) != streamMagic {
		return errors.New("collection is not PVLT0002")
	}
	oldFile, err := os.Open(path)
	if err != nil {
		return err
	}
	defer oldFile.Close()
	temp, err := os.CreateTemp(filepath.Dir(path), vaultTempPrefix(".vault-v2-upgrade", path))
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	oldRounds := int(binary.BigEndian.Uint64(oldHeader[8+saltSize : streamHeaderSize]))
	dek := deriveKey([]byte(password), oldHeader[8:8+saltSize], oldRounds)
	newHeader, newAEAD, err := newStreamV3HeaderWithDEK(password, dek)
	if err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(newHeader); err != nil {
		_ = temp.Close()
		return err
	}
	ordered := append([]Entry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })
	newEntries := make(map[string]Entry, len(entries))
	for _, entry := range ordered {
		if err := verifyEncryptedEntry(oldFile, oldAEAD, entry); err != nil {
			_ = temp.Close()
			return fmt.Errorf("verify item %q during PVLT0002 migration: %w", entry.Name, err)
		}
		position, err := temp.Seek(0, io.SeekCurrent)
		if err != nil {
			_ = temp.Close()
			return err
		}
		if _, err := oldFile.Seek(entry.Offset, io.SeekStart); err != nil {
			_ = temp.Close()
			return err
		}
		if _, err := io.CopyN(temp, oldFile, encodedRecordSize(entry.Size)); err != nil {
			_ = temp.Close()
			return err
		}
		entry.Offset = position
		newEntries[entry.Name] = entry
	}
	for i := range entries {
		entries[i] = newEntries[entries[i].Name]
	}
	if err := appendStreamV3Contents(temp, newHeader, newAEAD, newEntries, entries, tags, nil, streamV3Commit{}); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	reachFaultInjectionPoint("migration.v2-candidate-synced")
	if err := temp.Close(); err != nil {
		return err
	}
	if err := oldFile.Close(); err != nil {
		return err
	}
	reachFaultInjectionPoint("migration.v2-before-rename")
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	reachFaultInjectionPoint("migration.v2-after-rename")
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("PVLT0002 migration was installed but its directory could not be synchronized: %w", err)
	}
	reachFaultInjectionPoint("migration.v2-directory-synced")
	return nil
}

func upgradeStreamV3ToWrapped(path, password string) error {
	oldFile, err := os.Open(path)
	if err != nil {
		return err
	}
	defer oldFile.Close()
	oldHeader, oldAEAD, entries, tags, _, err := readStreamV3IndexFile(oldFile, password)
	if err != nil {
		return err
	}
	if isWrappedStreamV3Header(oldHeader) {
		return nil
	}
	dek, err := legacyStreamV3DEK(oldHeader, password)
	if err != nil {
		return err
	}
	newHeader, newAEAD, err := newStreamV3HeaderWithDEK(password, dek)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), vaultTempPrefix(".vault-v3-wrap", path))
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := temp.Write(newHeader); err != nil {
		_ = temp.Close()
		return err
	}
	ordered := append([]Entry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })
	newEntries := make(map[string]Entry, len(entries))
	for _, entry := range ordered {
		if err := verifyEncryptedEntry(oldFile, oldAEAD, entry); err != nil {
			_ = temp.Close()
			return fmt.Errorf("verify item %q during PVLT0003 migration: %w", entry.Name, err)
		}
		position, err := temp.Seek(0, io.SeekCurrent)
		if err != nil {
			_ = temp.Close()
			return err
		}
		if _, err := oldFile.Seek(entry.Offset, io.SeekStart); err != nil {
			_ = temp.Close()
			return err
		}
		if _, err := io.CopyN(temp, oldFile, encodedRecordSize(entry.Size)); err != nil {
			_ = temp.Close()
			return err
		}
		entry.Offset = position
		newEntries[entry.Name] = entry
	}
	for i := range entries {
		entries[i] = newEntries[entries[i].Name]
	}
	if err := appendStreamV3Contents(temp, newHeader, newAEAD, newEntries, entries, tags, nil, streamV3Commit{}); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	reachFaultInjectionPoint("migration.v3-wrap-candidate-synced")
	if err := temp.Close(); err != nil {
		return err
	}
	if err := oldFile.Close(); err != nil {
		return err
	}
	reachFaultInjectionPoint("migration.v3-wrap-before-rename")
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	reachFaultInjectionPoint("migration.v3-wrap-after-rename")
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("PVLT0003 key-envelope migration was installed but its directory could not be synchronized: %w", err)
	}
	reachFaultInjectionPoint("migration.v3-wrap-directory-synced")
	return nil
}

func makeEntryReaders(file *os.File, aead cipher.AEAD, entries []Entry) map[string]io.Reader {
	sources := make(map[string]io.Reader, len(entries))
	for _, entry := range entries {
		sources[entry.Name] = &entryReader{source: io.NewSectionReader(file, entry.Offset, encodedRecordSize(entry.Size)), aead: aead, entry: entry, remaining: entry.Size}
	}
	return sources
}

func verifyEncryptedEntry(file *os.File, aead cipher.AEAD, entry Entry) error {
	reader := &entryReader{
		source:    io.NewSectionReader(file, entry.Offset, encodedRecordSize(entry.Size)),
		aead:      aead,
		entry:     entry,
		remaining: entry.Size,
	}
	_, err := io.Copy(io.Discard, reader)
	_ = reader.Close()
	return err
}

func closeEntryReaders(sources map[string]io.Reader) {
	for _, source := range sources {
		if reader, ok := source.(io.Closer); ok {
			_ = reader.Close()
		}
	}
}

func appendStreamV3Contents(file *os.File, header []byte, aead cipher.AEAD, oldByName map[string]Entry, entries []Entry, tags []Tag, sources map[string]io.Reader, previous streamV3Commit) error {
	if err := validateEntryCount(len(entries)); err != nil {
		return err
	}
	for i := range entries {
		entry := &entries[i]
		if source, ok := sources[entry.Name]; ok {
			position, err := file.Seek(0, io.SeekCurrent)
			if err != nil {
				return err
			}
			entry.Offset = position
			updated, err := writeEncryptedEntry(file, aead, *entry, source)
			if err != nil {
				return fmt.Errorf("write item %q: %w", entry.Name, err)
			}
			*entry = updated
			reachFaultInjectionPoint("append.payload")
			continue
		}
		old, ok := oldByName[entry.Name]
		if !ok {
			return fmt.Errorf("missing data source for item %q", entry.Name)
		}
		entry.Offset, entry.Size, entry.Hash = old.Offset, old.Size, old.Hash
	}
	sequence := previous.Sequence + 1
	live := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		live[entry.Name] = struct{}{}
	}
	previousHash := ""
	if previous.Sequence > 0 {
		sum := sha256.Sum256(previous.Footer[:])
		previousHash = hex.EncodeToString(sum[:])
	}
	indexOffset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	manifest := streamV3Manifest{IntegrityMode: "records", Sequence: sequence, PreviousCommit: previous.FooterOffset, PreviousCommitHash: previousHash, Tags: makeTagCatalog(tags, tagsFromEntries(entries))}
	if previous.Sequence == 0 || sequence%streamV3CheckpointInterval == 0 {
		manifest.IndexMode = "snapshot"
		manifest.Entries = entries
	} else {
		manifest.IndexMode = "delta"
		for _, entry := range entries {
			old, exists := oldByName[entry.Name]
			if !exists || old.Size != entry.Size || old.Hash != entry.Hash || old.Offset != entry.Offset || !reflect.DeepEqual(old.Tags, entry.Tags) {
				manifest.Upserts = append(manifest.Upserts, entry)
			}
		}
		for name := range oldByName {
			if _, exists := live[name]; !exists {
				manifest.Deletes = append(manifest.Deletes, name)
			}
		}
		sort.Strings(manifest.Deletes)
	}
	plain, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if len(plain) > maxIndexSize {
		return errors.New("collection index exceeds the 16 MiB limit")
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := aead.Seal(nil, nonce, plain, streamV3IndexAAD(header))
	if _, err := file.Write(nonce); err != nil {
		return err
	}
	if _, err := file.Write(sealed); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.index-write")
	if err := file.Sync(); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.index-sync")
	footerOffset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if footerOffset != indexOffset+int64(len(nonce)+len(sealed)) {
		return errors.New("invalid PVLT0003 index position")
	}
	var footer [streamV3FooterSize]byte
	copy(footer[:8], streamV3CommitMagic)
	binary.BigEndian.PutUint64(footer[8:16], uint64(indexOffset))
	binary.BigEndian.PutUint64(footer[16:24], uint64(len(nonce)+len(sealed)))
	binary.BigEndian.PutUint64(footer[24:32], sequence)
	binary.BigEndian.PutUint64(footer[32:40], uint64(previous.FooterOffset))
	if _, err := file.Write(footer[:]); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.footer-write")
	if err := file.Sync(); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.footer-sync")
	if _, err := file.Write(streamV3CommitSeal(footer[:])); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.seal-write")
	if err := file.Sync(); err != nil {
		return err
	}
	reachFaultInjectionPoint("append.seal-sync")
	return nil
}

func createStreamV3Atomically(path string, header []byte, aead cipher.AEAD, entries []Entry, tags []Tag, sources map[string]io.Reader) error {
	temp, err := os.CreateTemp(filepath.Dir(path), vaultTempPrefix(".vault-v3-create", path))
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := temp.Write(header); err != nil {
		_ = temp.Close()
		return err
	}
	if err := appendStreamV3Contents(temp, header, aead, nil, entries, tags, sources, streamV3Commit{}); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return syncDirectory(path)
}

func rotateStreamV3DataKey(path, password string) error {
	oldFile, err := os.Open(path)
	if err != nil {
		return err
	}
	defer oldFile.Close()
	oldHeader, oldAEAD, entries, tags, err := readStreamIndexFile(oldFile, password)
	if err != nil {
		return err
	}
	if len(oldHeader) < 8 || (string(oldHeader[:8]) != streamMagic && string(oldHeader[:8]) != streamV3Magic) {
		return errors.New("data-key rotation requires a streaming collection")
	}
	newHeader, newAEAD, err := newStreamV3Cipher(password)
	if err != nil {
		return err
	}
	sources := makeEntryReaders(oldFile, oldAEAD, entries)
	temp, err := os.CreateTemp(filepath.Dir(path), vaultTempPrefix(".vault-v3-key-rotation", path))
	if err != nil {
		closeEntryReaders(sources)
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := temp.Write(newHeader); err != nil {
		_ = temp.Close()
		closeEntryReaders(sources)
		return err
	}
	if err := appendStreamV3Contents(temp, newHeader, newAEAD, nil, entries, tags, sources, streamV3Commit{}); err != nil {
		_ = temp.Close()
		closeEntryReaders(sources)
		return err
	}
	closeEntryReaders(sources)
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	reachFaultInjectionPoint("rotation.candidate-synced")
	if err := temp.Close(); err != nil {
		return err
	}
	if err := oldFile.Close(); err != nil {
		return err
	}
	reachFaultInjectionPoint("rotation.before-rename")
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	reachFaultInjectionPoint("rotation.after-rename")
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("DEK rotation was installed but its directory could not be synchronized: %w", err)
	}
	reachFaultInjectionPoint("rotation.directory-synced")
	return nil
}

func compactStreamV3(path, password string) error {
	return compactStreamV3WithOptions(path, password, 0, CompactionOptions{})
}

func compactStreamV3WithOptions(path, password string, expectedSize int64, options CompactionOptions) error {
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	sourceInfo, err := source.Stat()
	if err != nil {
		return err
	}
	var magic [8]byte
	if _, err := source.ReadAt(magic[:], 0); err != nil {
		return err
	}
	var header []byte
	var aead cipher.AEAD
	var entries []Entry
	var tags []Tag
	switch string(magic[:]) {
	case streamV3Magic:
		header, aead, entries, tags, _, err = readStreamV3IndexFile(source, password)
	case streamMagic:
		header, aead, entries, tags, err = readStreamIndexFile(source, password)
	default:
		return errors.New("compaction requires a PVLT0002 or PVLT0003 collection")
	}
	if err != nil {
		return err
	}
	return compactStreamV3Snapshot(path, source, sourceInfo, string(magic[:]), header, aead, entries, tags, expectedSize, options, true, password)
}

func compactionTempPrefix(path string) string {
	return vaultTempPrefix(".vault-v3-compact", path)
}

func vaultTempPrefix(kind, path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = filepath.Clean(absolute)
	}
	sum := sha256.Sum256([]byte(filepath.Clean(path)))
	return fmt.Sprintf("%s-%x-", kind, sum[:8])
}

func cleanupAbandonedOperationTemps(path string) error {
	for _, kind := range []string{
		".vault-v3-compact",
		".vault-v3-key-rotation",
		".vault-v3-wrap",
		".vault-v2-upgrade",
		".vault-v3-create",
		".vault-stream",
		".vault-upgrade",
	} {
		pattern := filepath.Join(filepath.Dir(path), vaultTempPrefix(kind, path)+"*")
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		for _, candidate := range matches {
			info, err := os.Lstat(candidate)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				continue
			}
			if err := os.Remove(candidate); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func compactStreamV3Snapshot(path string, source *os.File, sourceInfo os.FileInfo, sourceFormat string, header []byte, aead cipher.AEAD, entries []Entry, tags []Tag, expectedSize int64, options CompactionOptions, allowRewrap bool, password string) error {
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	defer source.Close()
	directory := filepath.Dir(path)
	outputHeader, outputAEAD := header, aead
	var err error
	if allowRewrap && (sourceFormat == streamMagic || !isWrappedStreamV3Header(header)) {
		var dek []byte
		if sourceFormat == streamMagic {
			rounds := int(binary.BigEndian.Uint64(header[8+saltSize : streamHeaderSize]))
			dek = deriveKey([]byte(password), header[8:8+saltSize], rounds)
		} else {
			dek, err = legacyStreamV3DEK(header, password)
			if err != nil {
				return err
			}
		}
		outputHeader, outputAEAD, err = newStreamV3HeaderWithDEK(password, dek)
		if err != nil {
			return err
		}
	}
	outputSize, err := estimateCompactedStreamV3Size(int64(len(outputHeader)), outputAEAD, entries, tags)
	if err != nil {
		return err
	}
	if expectedSize != 0 && expectedSize != outputSize {
		return fmt.Errorf("compaction size estimate changed: expected %d bytes, computed %d bytes", expectedSize, outputSize)
	}
	expectedSize = outputSize
	var encryptedTotal, plaintextTotal int64
	for _, entry := range entries {
		var ok bool
		encryptedTotal, ok = addUsageBytes(encryptedTotal, encodedRecordSize(entry.Size))
		if !ok {
			return errors.New("compaction byte count overflows")
		}
		plaintextTotal, ok = addUsageBytes(plaintextTotal, entry.Size)
		if !ok {
			return errors.New("compaction plaintext count overflows")
		}
	}
	notifyCompactionProgress(options, CompactionStagePreparing, 0, encryptedTotal, true)
	if err := ctx.Err(); err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, compactionTempPrefix(path))
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() {
		_ = os.Remove(tempPath)
		reachFaultInjectionPoint("compaction.temp-cleanup")
	}()
	if _, err := temp.Write(outputHeader); err != nil {
		_ = temp.Close()
		return err
	}
	ordered := append([]Entry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })
	updated := make(map[string]Entry, len(entries))
	var copiedBytes int64
	lastCopyReport := int64(0)
	lastSpaceCheck := int64(0)
	copyStarted := time.Now()
	copyStart := int64(len(outputHeader))
	checkRemainingSpace := func(processed int64) error {
		remaining := expectedSize - copyStart - processed + compactionFreeSpaceReserve
		if remaining < 0 {
			return errors.New("compaction wrote beyond its estimated candidate size")
		}
		return checkCompactionFreeSpace(directory, remaining)
	}
	notifyCompactionProgress(options, CompactionStageCopying, 0, encryptedTotal, true)
	for _, entry := range ordered {
		if err := ctx.Err(); err != nil {
			_ = temp.Close()
			return err
		}
		position, err := temp.Seek(0, io.SeekCurrent)
		if err != nil {
			_ = temp.Close()
			return err
		}
		entryBytes := encodedRecordSize(entry.Size)
		if err := checkRemainingSpace(copiedBytes); err != nil {
			_ = temp.Close()
			return err
		}
		section := io.NewSectionReader(source, entry.Offset, entryBytes)
		if copyErr := injectFaultErrorPoint("compaction.payload-copy"); copyErr != nil {
			_ = temp.Close()
			return fmt.Errorf("copy item %q during compaction: %w", entry.Name, copyErr)
		}
		copyErr := copyEncryptedRecordWithContext(ctx, temp, section, entryBytes, func(written int64) error {
			copiedBytes += written
			if options.MaxBytesPerSecond > 0 {
				targetElapsed := time.Duration(float64(copiedBytes) * float64(time.Second) / float64(options.MaxBytesPerSecond))
				if delay := targetElapsed - time.Since(copyStarted); delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return ctx.Err()
					case <-timer.C:
					}
				}
			}
			if copiedBytes-lastSpaceCheck >= 16<<20 || copiedBytes == encryptedTotal {
				lastSpaceCheck = copiedBytes
				if err := checkRemainingSpace(copiedBytes); err != nil {
					return err
				}
			}
			if copiedBytes-lastCopyReport >= 4<<20 || copiedBytes == encryptedTotal {
				lastCopyReport = copiedBytes
				notifyCompactionProgress(options, CompactionStageCopying, copiedBytes, encryptedTotal, true)
			}
			return ctx.Err()
		})
		if copyErr != nil {
			_ = temp.Close()
			return fmt.Errorf("copy item %q during compaction: %w", entry.Name, copyErr)
		}
		entry.Offset = position
		updated[entry.Name] = entry
	}
	for i := range entries {
		entries[i] = updated[entries[i].Name]
	}
	if err := ctx.Err(); err != nil {
		_ = temp.Close()
		return err
	}
	position, err := temp.Seek(0, io.SeekCurrent)
	if err != nil {
		_ = temp.Close()
		return err
	}
	if err := checkCompactionFreeSpace(directory, expectedSize-position+compactionFreeSpaceReserve); err != nil {
		_ = temp.Close()
		return err
	}
	if err := appendStreamV3Contents(temp, outputHeader, outputAEAD, updated, entries, tags, nil, streamV3Commit{}); err != nil {
		_ = temp.Close()
		return err
	}
	candidateInfo, err := temp.Stat()
	if err != nil {
		_ = temp.Close()
		return err
	}
	if candidateInfo.Size() != expectedSize {
		_ = temp.Close()
		return fmt.Errorf("compaction candidate size mismatch: expected %d bytes, got %d", expectedSize, candidateInfo.Size())
	}
	var candidateHeader []byte
	var candidateAEAD cipher.AEAD
	var candidateEntries []Entry
	var candidateTags []Tag
	if allowRewrap {
		candidateHeader, candidateAEAD, candidateEntries, candidateTags, _, err = readStreamV3IndexFile(temp, password)
	} else {
		candidateHeader, candidateAEAD, candidateEntries, candidateTags, _, err = readStreamV3IndexWithSessionKey(temp, outputHeader, outputAEAD)
	}
	if err != nil {
		_ = temp.Close()
		return fmt.Errorf("validate compacted candidate index: %w", err)
	}
	if string(candidateHeader) != string(outputHeader) || !reflect.DeepEqual(candidateEntries, entries) || !reflect.DeepEqual(candidateTags, tags) {
		_ = temp.Close()
		return errors.New("compacted candidate metadata differs from the source snapshot")
	}
	notifyCompactionProgress(options, CompactionStageVerifying, 0, plaintextTotal, true)
	var verifiedBytes int64
	lastVerifyReport := int64(0)
	for _, entry := range candidateEntries {
		if err := verifyEncryptedEntryWithContext(ctx, temp, candidateAEAD, entry, func(read int64) error {
			verifiedBytes += read
			if verifiedBytes-lastVerifyReport >= 4<<20 || verifiedBytes == plaintextTotal {
				lastVerifyReport = verifiedBytes
				notifyCompactionProgress(options, CompactionStageVerifying, verifiedBytes, plaintextTotal, true)
			}
			return ctx.Err()
		}); err != nil {
			_ = temp.Close()
			return fmt.Errorf("verify item %q in compacted candidate: %w", entry.Name, err)
		}
	}
	if err := ensureStorageSnapshotUnchanged(path, source, sourceInfo); err != nil {
		_ = temp.Close()
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := injectFaultErrorPoint("compaction.candidate-sync"); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	reachFaultInjectionPoint("compaction.candidate-synced")
	if err := temp.Close(); err != nil {
		return err
	}
	if err := source.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	notifyCompactionProgress(options, CompactionStagePublishing, encryptedTotal, encryptedTotal, false)
	reachFaultInjectionPoint("compaction.before-rename")
	if err := injectFaultErrorPoint("compaction.rename"); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	reachFaultInjectionPoint("compaction.after-rename")
	if err := injectFaultErrorPoint("compaction.directory-sync"); err != nil {
		return fmt.Errorf("container was replaced but its directory could not be synchronized: %w", err)
	}
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("container was replaced but its directory could not be synchronized: %w", err)
	}
	reachFaultInjectionPoint("compaction.directory-synced")
	published, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("container was replaced but could not be reopened for validation: %w", err)
	}
	var publishedEntries []Entry
	var publishedTags []Tag
	var validateErr error
	if allowRewrap {
		_, _, publishedEntries, publishedTags, _, validateErr = readStreamV3IndexFile(published, password)
	} else {
		_, _, publishedEntries, publishedTags, _, validateErr = readStreamV3IndexWithSessionKey(published, outputHeader, outputAEAD)
	}
	closeErr := published.Close()
	if validateErr != nil {
		return fmt.Errorf("container was replaced but post-publication validation failed: %w", validateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("container was replaced but validation handle close failed: %w", closeErr)
	}
	if !reflect.DeepEqual(publishedEntries, candidateEntries) || !reflect.DeepEqual(publishedTags, candidateTags) {
		return errors.New("container was replaced but published metadata differs from the verified candidate")
	}
	notifyCompactionProgress(options, CompactionStageCompleted, encryptedTotal, encryptedTotal, false)
	return nil
}

func notifyCompactionProgress(options CompactionOptions, stage string, processed, total int64, cancellable bool) {
	if options.Progress != nil {
		options.Progress(CompactionProgress{Stage: stage, ProcessedBytes: processed, TotalBytes: total, Cancellable: cancellable})
	}
}

func checkCompactionFreeSpace(directory string, remaining int64) error {
	if remaining < 0 {
		return errors.New("invalid remaining compaction size")
	}
	available, known, err := availableDiskBytes(directory)
	if err != nil {
		return fmt.Errorf("cannot check free disk space during compaction: %w", err)
	}
	if !known {
		return errors.New("free disk space is unavailable during compaction")
	}
	return requireFreeSpace(remaining, available)
}

func copyEncryptedRecordWithContext(ctx context.Context, destination io.Writer, source io.Reader, length int64, progress func(int64) error) error {
	buffer := make([]byte, 256<<10)
	defer clear(buffer)
	for remaining := length; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := int64(len(buffer))
		if remaining < chunk {
			chunk = remaining
		}
		n, err := io.ReadFull(source, buffer[:chunk])
		if err != nil {
			return asUnexpectedEOF(err)
		}
		written, err := destination.Write(buffer[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		remaining -= int64(written)
		if progress != nil {
			if err := progress(int64(written)); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyEncryptedEntryWithContext(ctx context.Context, file *os.File, aead cipher.AEAD, entry Entry, progress func(int64) error) error {
	reader := &entryReader{
		source:    io.NewSectionReader(file, entry.Offset, encodedRecordSize(entry.Size)),
		aead:      aead,
		entry:     entry,
		remaining: entry.Size,
	}
	defer reader.Close()
	buffer := make([]byte, 64<<10)
	defer clear(buffer)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := reader.Read(buffer)
		if n > 0 && progress != nil {
			if progressErr := progress(int64(n)); progressErr != nil {
				return progressErr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
