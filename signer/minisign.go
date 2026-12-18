// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
)

// Minisign wire constants matching jedisct1/minisign and tauri-apps/minisign-verify.
const (
	minisignPubKeyBytes = 2 + 8 + ed25519.PublicKeySize // "Ed" + keyID[8] + pub[32] = 42 bytes
	minisignSigBytes    = 2 + 8 + ed25519.SignatureSize // ("Ed"|"ED") + keyID[8] + sig[64] = 74 bytes

	minisignUntrustedPrefix = "untrusted comment: "
	minisignTrustedPrefix   = "trusted comment: "
)

var (
	minisignAlgLegacy    = [2]byte{'E', 'd'} // pure Ed25519 over raw message
	minisignAlgPrehashed = [2]byte{'E', 'D'} // Ed25519 over BLAKE2b-512(message)
)

// MinisignKeyID derives a deterministic 8-byte minisign key identifier from an
// Ed25519 public key.
func MinisignKeyID(pub ed25519.PublicKey) [8]byte {
	h := sha256.New()
	h.Write([]byte("hanzo:kms:minisign:keyid:v1:"))
	h.Write(pub)
	sum := h.Sum(nil)
	var id [8]byte
	copy(id[:], sum[:8])
	return id
}

// MinisignKeyIDHex formats the 8-byte minisign key ID using minisign's
// canonical uppercase uint64 little-endian hex display convention.
func MinisignKeyIDHex(keyID [8]byte) string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(keyID[:]))
}

// FormatMinisignPublicKey returns both the 2-line minisign public key text and
// the base64-wrapped string expected by Tauri updater's `plugins.updater.pubkey`.
func FormatMinisignPublicKey(keyID [8]byte, pub ed25519.PublicKey) (rawText string, tauriB64 string) {
	buf := make([]byte, minisignPubKeyBytes)
	copy(buf[0:2], minisignAlgLegacy[:])
	copy(buf[2:10], keyID[:])
	copy(buf[10:42], pub)

	rawText = fmt.Sprintf("%sminisign public key: %s\n%s",
		minisignUntrustedPrefix,
		MinisignKeyIDHex(keyID),
		base64.StdEncoding.EncodeToString(buf),
	)
	tauriB64 = base64.StdEncoding.EncodeToString([]byte(rawText + "\n"))
	return rawText, tauriB64
}

// ParseMinisignPublicKey parses a minisign public key in any of its three
// canonical forms:
//   - Tauri `tauri.conf.json` base64-encoded 2-line pubkey
//   - Standard 2-line minisign `.pub` text
//   - Bare base64 42-byte minisign pubkey line
func ParseMinisignPublicKey(input string) ([8]byte, ed25519.PublicKey, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return [8]byte{}, nil, errors.New("minisign: empty public key")
	}

	// If single-line without comment prefix, try decoding as Tauri base64-wrapped
	// 2-line text first, then as raw 42-byte base64 key.
	if !strings.Contains(s, "\n") && !strings.HasPrefix(s, minisignUntrustedPrefix) {
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return [8]byte{}, nil, fmt.Errorf("minisign: decode public key: %w", err)
		}
		if len(decoded) == minisignPubKeyBytes && decoded[0] == 'E' && decoded[1] == 'd' {
			return parseMinisignPubBytes(decoded)
		}
		s = strings.TrimSpace(string(decoded))
	}

	lines := splitNonEmptyLines(s)
	if len(lines) != 2 || !strings.HasPrefix(lines[0], minisignUntrustedPrefix) {
		return [8]byte{}, nil, errors.New("minisign: malformed 2-line public key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return [8]byte{}, nil, fmt.Errorf("minisign: decode public key payload: %w", err)
	}
	return parseMinisignPubBytes(raw)
}

func parseMinisignPubBytes(raw []byte) ([8]byte, ed25519.PublicKey, error) {
	if len(raw) != minisignPubKeyBytes {
		return [8]byte{}, nil, fmt.Errorf("minisign: public key length=%d, want %d", len(raw), minisignPubKeyBytes)
	}
	if raw[0] != 'E' || raw[1] != 'd' {
		return [8]byte{}, nil, fmt.Errorf("minisign: unsupported public key algorithm %q", string(raw[0:2]))
	}
	var keyID [8]byte
	copy(keyID[:], raw[2:10])
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, raw[10:42])
	return keyID, pub, nil
}

// BuildMinisignTrustedComment constructs a sanitized single-line minisign
// trusted comment binding the release provenance metadata directly into the
// global Ed25519 signature.
func BuildMinisignTrustedComment(req SignRequest, signedAt time.Time) string {
	parts := []string{
		fmt.Sprintf("timestamp:%d", signedAt.UTC().Unix()),
		"repo:" + req.RepoID,
		"commit:" + req.CommitSHA,
		"sha256:" + req.ArtifactSHA256,
		"provenance:" + req.ProvenanceDigest,
		"caller:" + req.CallerSub,
	}
	if req.ReleaseVersion != "" {
		parts = append(parts, "version:"+req.ReleaseVersion)
	}
	if req.ApprovalID != "" {
		parts = append(parts, "approval:"+req.ApprovalID)
	}
	return strings.Join(parts, "\t")
}

// FormatMinisignSignature formats a 4-line minisign signature and its Tauri
// updater `.sig` base64 representation.
func FormatMinisignSignature(keyID [8]byte, prehashed bool, primarySig []byte, trustedComment string, globalSig []byte) (rawText string, tauriSigB64 string, err error) {
	if len(primarySig) != ed25519.SignatureSize {
		return "", "", fmt.Errorf("minisign: primary signature length=%d, want %d", len(primarySig), ed25519.SignatureSize)
	}
	if len(globalSig) != ed25519.SignatureSize {
		return "", "", fmt.Errorf("minisign: global signature length=%d, want %d", len(globalSig), ed25519.SignatureSize)
	}
	if strings.ContainsAny(trustedComment, "\r\n") {
		return "", "", errors.New("minisign: trusted comment must not contain newlines")
	}

	buf := make([]byte, minisignSigBytes)
	if prehashed {
		copy(buf[0:2], minisignAlgPrehashed[:])
	} else {
		copy(buf[0:2], minisignAlgLegacy[:])
	}
	copy(buf[2:10], keyID[:])
	copy(buf[10:74], primarySig)

	rawText = fmt.Sprintf("%ssignature from hanzo kms key %s\n%s\n%s%s\n%s",
		minisignUntrustedPrefix,
		MinisignKeyIDHex(keyID),
		base64.StdEncoding.EncodeToString(buf),
		minisignTrustedPrefix,
		trustedComment,
		base64.StdEncoding.EncodeToString(globalSig),
	)
	tauriSigB64 = base64.StdEncoding.EncodeToString([]byte(rawText + "\n"))
	return rawText, tauriSigB64, nil
}

// VerifyMinisignSignature verifies a minisign / Tauri updater signature (either
// raw 4-line text or Tauri base64-wrapped `.sig`) against a minisign public key.
//
// For prehashed ("ED") signatures: verifies against prehashedBLAKE2b512 if
// non-empty, otherwise computes BLAKE2b-512(artifactData).
// For legacy ("Ed") signatures: verifies against artifactData if non-empty,
// otherwise against artifactSHA256 (32-byte digest).
//
// In all cases, both the key ID match, the primary Ed25519 signature, AND the
// global Ed25519 signature over (primarySig || trustedComment) MUST succeed.
func VerifyMinisignSignature(pubKeyStr, sigStr string, artifactData, prehashedBLAKE2b512, artifactSHA256 []byte) (string, bool, error) {
	pubKeyID, pub, err := ParseMinisignPublicKey(pubKeyStr)
	if err != nil {
		return "", false, err
	}

	rawSigText, err := unwrapMinisignText(sigStr)
	if err != nil {
		return "", false, err
	}

	lines := splitNonEmptyLines(rawSigText)
	if len(lines) != 4 {
		return "", false, fmt.Errorf("minisign: expected 4 lines, got %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], minisignUntrustedPrefix) {
		return "", false, errors.New("minisign: missing untrusted comment header")
	}
	if !strings.HasPrefix(lines[2], minisignTrustedPrefix) {
		return "", false, errors.New("minisign: missing trusted comment header")
	}

	sigBin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sigBin) != minisignSigBytes {
		return "", false, errors.New("minisign: malformed signature block")
	}
	globalSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(globalSig) != ed25519.SignatureSize {
		return "", false, errors.New("minisign: malformed global signature block")
	}

	var sigAlg [2]byte
	copy(sigAlg[:], sigBin[0:2])
	var sigKeyID [8]byte
	copy(sigKeyID[:], sigBin[2:10])
	primarySig := sigBin[10:74]

	if sigKeyID != pubKeyID {
		return "", false, nil
	}

	var msg []byte
	switch sigAlg {
	case minisignAlgPrehashed:
		switch {
		case len(prehashedBLAKE2b512) == blake2b.Size:
			msg = prehashedBLAKE2b512
		case len(artifactData) > 0:
			sum := blake2b.Sum512(artifactData)
			msg = sum[:]
		default:
			return "", false, errors.New("minisign: prehashed (ED) signature requires artifact_data or 64-byte artifact_blake2b512")
		}
	case minisignAlgLegacy:
		switch {
		case len(artifactData) > 0:
			msg = artifactData
		case len(artifactSHA256) == 32:
			msg = artifactSHA256
		default:
			return "", false, errors.New("minisign: legacy (Ed) signature requires artifact_data or 32-byte artifact_sha256")
		}
	default:
		return "", false, fmt.Errorf("minisign: unknown signature algorithm %q", string(sigAlg[:]))
	}

	if !ed25519.Verify(pub, msg, primarySig) {
		return "", false, nil
	}

	trustedComment := strings.TrimPrefix(lines[2], minisignTrustedPrefix)
	globalInput := make([]byte, 0, len(primarySig)+len(trustedComment))
	globalInput = append(globalInput, primarySig...)
	globalInput = append(globalInput, trustedComment...)
	if !ed25519.Verify(pub, globalInput, globalSig) {
		return "", false, nil
	}

	return trustedComment, true, nil
}

func unwrapMinisignText(sigStr string) (string, error) {
	s := strings.TrimSpace(sigStr)
	if s == "" {
		return "", errors.New("minisign: empty signature")
	}
	if strings.HasPrefix(s, minisignUntrustedPrefix) {
		return s, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("minisign: decode signature: %w", err)
	}
	text := strings.TrimSpace(string(decoded))
	if !strings.HasPrefix(text, minisignUntrustedPrefix) {
		return "", errors.New("minisign: decoded signature missing untrusted comment header")
	}
	return text, nil
}

func splitNonEmptyLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	raw := strings.Split(s, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
