// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/scrypt"
)

// Minisign wire constants matching jedisct1/minisign and tauri-apps/minisign-verify.
const (
	minisignPubKeyBytes    = 2 + 8 + ed25519.PublicKeySize   // "Ed" + keyID[8] + pub[32] = 42 bytes
	minisignSigBytes       = 2 + 8 + ed25519.SignatureSize   // ("Ed"|"ED") + keyID[8] + sig[64] = 74 bytes
	minisignSecretKeyBytes = 2 + 2 + 2 + 32 + 8 + 8 + 104    // 158 bytes
	minisignKeynumSKBytes  = 8 + ed25519.PrivateKeySize + 32 // keynum[8] + sk[64] + blake2b256[32] = 104 bytes

	// Safe upper bounds for libsodium scrypt decryption parameters (matching
	// minisign sensitive defaults: opslimit=33554432, memlimit=1 GiB).
	minisignMaxOpsLimit uint64 = 1 << 28
	minisignMaxMemLimit uint64 = 1 << 30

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

// ParseMinisignKeyIDHex parses a 16-hex-character minisign key ID string back
// into its canonical 8-byte little-endian representation.
func ParseMinisignKeyIDHex(s string) ([8]byte, error) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) != 16 {
		return [8]byte{}, fmt.Errorf("%w: minisign_key_id must be 16 hex chars, got %d", ErrInvalidRequest, len(trimmed))
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != 8 {
		return [8]byte{}, fmt.Errorf("%w: invalid minisign_key_id hex", ErrInvalidRequest)
	}
	// MinisignKeyIDHex formats binary.LittleEndian.Uint64(keyID[:]) as big-endian hex.
	val := binary.BigEndian.Uint64(raw)
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], val)
	return id, nil
}

// MinisignPublicKeyPayload returns the canonical 42-byte minisign public key
// binary payload ("Ed" || keyID[8] || pub[32]).
func MinisignPublicKeyPayload(keyID [8]byte, pub ed25519.PublicKey) []byte {
	buf := make([]byte, minisignPubKeyBytes)
	copy(buf[0:2], minisignAlgLegacy[:])
	copy(buf[2:10], keyID[:])
	copy(buf[10:42], pub)
	return buf
}

// FormatMinisignPublicKey returns both the 2-line minisign public key text and
// the base64-wrapped string expected by Tauri updater's `plugins.updater.pubkey`.
func FormatMinisignPublicKey(keyID [8]byte, pub ed25519.PublicKey) (rawText string, tauriB64 string) {
	buf := MinisignPublicKeyPayload(keyID, pub)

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

// ParseMinisignPrivateKey parses and (when encrypted with "Sc") decrypts a
// minisign / Tauri updater secret key in-memory, preserving its exact 8-byte
// minisign key ID and 64-byte Ed25519 private key. All intermediate secret
// buffers (decoded bytes, scrypt keystream, checksum input) are zeroized before
// returning.
//
// Supported input encodings:
//   - Raw 2-line minisign secret key text ("untrusted comment: ...\n<base64>")
//   - Base64-wrapped 2-line minisign secret key text (Tauri TAURI_SIGNING_PRIVATE_KEY)
//   - Bare base64 158-byte minisign secret key payload
//   - Raw 158-byte binary minisign secret key
func ParseMinisignPrivateKey(input, passphrase []byte) ([8]byte, ed25519.PrivateKey, error) {
	raw, err := decodeMinisignSecretPayload(input)
	if err != nil {
		return [8]byte{}, nil, err
	}
	defer zeroBytes(raw)

	if len(raw) != minisignSecretKeyBytes {
		return [8]byte{}, nil, fmt.Errorf("%w: minisign secret key length=%d, want %d", ErrInvalidRequest, len(raw), minisignSecretKeyBytes)
	}
	if raw[0] != 'E' || raw[1] != 'd' {
		return [8]byte{}, nil, fmt.Errorf("%w: unsupported minisign secret key algorithm %q", ErrInvalidRequest, string(raw[0:2]))
	}
	if raw[4] != 'B' || raw[5] != '2' {
		return [8]byte{}, nil, fmt.Errorf("%w: unsupported minisign checksum algorithm %q", ErrInvalidRequest, string(raw[4:6]))
	}

	keynumSK := make([]byte, minisignKeynumSKBytes)
	copy(keynumSK, raw[54:158])
	defer zeroBytes(keynumSK)

	kdfAlg := raw[2:4]
	switch {
	case kdfAlg[0] == 'S' && kdfAlg[1] == 'c':
		salt := raw[6:38]
		opslimit := binary.LittleEndian.Uint64(raw[38:46])
		memlimit := binary.LittleEndian.Uint64(raw[46:54])
		n, r, p, err := minisignScryptParams(opslimit, memlimit)
		if err != nil {
			return [8]byte{}, nil, err
		}
		stream, err := scrypt.Key(passphrase, salt, n, r, p, minisignKeynumSKBytes)
		if err != nil {
			return [8]byte{}, nil, fmt.Errorf("%w: minisign scrypt KDF failed: %v", ErrInvalidPassphrase, err)
		}
		defer zeroBytes(stream)
		for i := range keynumSK {
			keynumSK[i] ^= stream[i]
		}

	case kdfAlg[0] == 0 && kdfAlg[1] == 0:
		// Unencrypted minisign secret key (minisign -G -W / tauri signer without password).

	default:
		return [8]byte{}, nil, fmt.Errorf("%w: unsupported minisign KDF %q", ErrInvalidRequest, string(kdfAlg))
	}

	// Verify BLAKE2b-256(sig_alg[2] || keynum[8] || sk[64]) == chk[32].
	chkInput := make([]byte, 2+8+ed25519.PrivateKeySize)
	copy(chkInput[0:2], raw[0:2])
	copy(chkInput[2:74], keynumSK[0:72])
	defer zeroBytes(chkInput)
	gotSum := blake2b.Sum256(chkInput)
	if subtle.ConstantTimeCompare(gotSum[:], keynumSK[72:104]) != 1 {
		return [8]byte{}, nil, fmt.Errorf("%w: minisign checksum verification failed", ErrInvalidPassphrase)
	}

	// Validate Ed25519 seed/public-key consistency.
	derived := ed25519.NewKeyFromSeed(keynumSK[8:40])
	defer zeroBytes(derived)
	if subtle.ConstantTimeCompare(derived[32:64], keynumSK[40:72]) != 1 {
		return [8]byte{}, nil, fmt.Errorf("%w: minisign ed25519 public key mismatch", ErrInvalidPassphrase)
	}

	var keyID [8]byte
	copy(keyID[:], keynumSK[0:8])
	priv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(priv, keynumSK[8:72])
	return keyID, priv, nil
}

// isMinisignPrivateKeyFormat reports whether input appears to be encoded in a
// minisign secret key format (as opposed to a bare Ed25519 seed or PEM key).
func isMinisignPrivateKeyFormat(input []byte) bool {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == minisignSecretKeyBytes && trimmed[0] == 'E' && trimmed[1] == 'd' && trimmed[4] == 'B' && trimmed[5] == '2' {
		return true
	}
	if bytes.HasPrefix(trimmed, []byte(minisignUntrustedPrefix)) {
		return true
	}
	if !bytes.ContainsAny(trimmed, "\r\n") && len(trimmed) > 0 {
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(trimmed)))
		defer zeroBytes(decoded)
		n, err := base64.StdEncoding.Decode(decoded, trimmed)
		if err == nil {
			d := bytes.TrimSpace(decoded[:n])
			if len(d) == minisignSecretKeyBytes && d[0] == 'E' && d[1] == 'd' && d[4] == 'B' && d[5] == '2' {
				return true
			}
			if bytes.HasPrefix(d, []byte(minisignUntrustedPrefix)) {
				return true
			}
		}
	}
	return false
}

func decodeMinisignSecretPayload(input []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty minisign private key", ErrInvalidRequest)
	}
	// Case 1: raw 158-byte binary minisign secret key.
	if len(trimmed) == minisignSecretKeyBytes && trimmed[0] == 'E' && trimmed[1] == 'd' && trimmed[4] == 'B' && trimmed[5] == '2' {
		out := make([]byte, minisignSecretKeyBytes)
		copy(out, trimmed)
		return out, nil
	}

	work := make([]byte, len(trimmed))
	copy(work, trimmed)
	defer zeroBytes(work)

	// Case 2: single-line base64 (either 158-byte binary payload OR base64-wrapped 2-line Tauri secret key).
	if !bytes.ContainsAny(work, "\r\n") && !bytes.HasPrefix(work, []byte(minisignUntrustedPrefix)) {
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(work)))
		n, err := base64.StdEncoding.Decode(decoded, work)
		if err != nil {
			zeroBytes(decoded)
			return nil, fmt.Errorf("%w: decode minisign private key base64: %v", ErrInvalidRequest, err)
		}
		if n == minisignSecretKeyBytes && decoded[0] == 'E' && decoded[1] == 'd' && decoded[4] == 'B' && decoded[5] == '2' {
			out := make([]byte, minisignSecretKeyBytes)
			copy(out, decoded[:n])
			zeroBytes(decoded)
			return out, nil
		}
		// Base64-wrapped 2-line minisign text (Tauri format).
		trimmedDecoded := bytes.TrimSpace(decoded[:n])
		next := make([]byte, len(trimmedDecoded))
		copy(next, trimmedDecoded)
		zeroBytes(decoded)
		zeroBytes(work)
		work = next
	}

	// Case 3: 2-line minisign secret key text ("untrusted comment: ...\n<base64>").
	normalized := bytes.ReplaceAll(work, []byte("\r\n"), []byte("\n"))
	defer zeroBytes(normalized)
	rawLines := bytes.Split(normalized, []byte("\n"))
	var lines [][]byte
	for _, line := range rawLines {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, bytes.TrimSpace(line))
		}
	}
	if len(lines) != 2 || !bytes.HasPrefix(lines[0], []byte(minisignUntrustedPrefix)) {
		return nil, fmt.Errorf("%w: malformed 2-line minisign private key", ErrInvalidRequest)
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(lines[1])))
	n, err := base64.StdEncoding.Decode(out, lines[1])
	if err != nil {
		zeroBytes(out)
		return nil, fmt.Errorf("%w: decode minisign private key payload: %v", ErrInvalidRequest, err)
	}
	res := make([]byte, n)
	copy(res, out[:n])
	zeroBytes(out)
	return res, nil
}

// minisignScryptParams maps libsodium crypto_pwhash_scryptsalsa208sha256
// (opslimit, memlimit) into scrypt (N, r, p) matching libsodium's pickparams.
func minisignScryptParams(opslimit, memlimit uint64) (n, r, p int, err error) {
	if memlimit == 0 || memlimit > minisignMaxMemLimit {
		return 0, 0, 0, fmt.Errorf("%w: minisign scrypt memlimit %d out of allowed bounds", ErrInvalidRequest, memlimit)
	}
	if opslimit == 0 || opslimit > minisignMaxOpsLimit {
		return 0, 0, 0, fmt.Errorf("%w: minisign scrypt opslimit %d out of allowed bounds", ErrInvalidRequest, opslimit)
	}
	if opslimit < 32768 {
		opslimit = 32768
	}
	const rVal uint64 = 8
	var nLog2 uint
	var pVal uint64
	if opslimit < memlimit/32 {
		pVal = 1
		maxN := opslimit / (rVal * 4)
		for nLog2 = 1; nLog2 < 30; nLog2++ {
			if (uint64(1) << nLog2) > maxN/2 {
				break
			}
		}
	} else {
		maxN := memlimit / (rVal * 128)
		for nLog2 = 1; nLog2 < 30; nLog2++ {
			if (uint64(1) << nLog2) > maxN/2 {
				break
			}
		}
		maxRP := (opslimit / 4) / (uint64(1) << nLog2)
		if maxRP > 0x3fffffff {
			maxRP = 0x3fffffff
		}
		pVal = maxRP / rVal
	}
	nVal := uint64(1) << nLog2
	if nVal < 2 || pVal < 1 || nVal > (1<<20) || pVal > 64 {
		return 0, 0, 0, fmt.Errorf("%w: invalid derived minisign scrypt parameters (N=%d, r=%d, p=%d)", ErrInvalidRequest, nVal, rVal, pVal)
	}
	return int(nVal), int(rVal), int(pVal), nil
}

// FormatMinisignPrivateKey encodes an Ed25519 private key in standard minisign /
// Tauri secret key format. When passphrase is non-empty, the key is encrypted
// with scrypt ("Sc", interactive parameters: opslimit=524288, memlimit=16MiB);
// when passphrase is empty, an unencrypted ("\x00\x00") minisign secret key is
// emitted. Intended for key-migration tooling and tests.
func FormatMinisignPrivateKey(keyID [8]byte, priv ed25519.PrivateKey, passphrase []byte) (rawText string, tauriB64 string, err error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", "", fmt.Errorf("%w: ed25519 private key length=%d, want %d", ErrInvalidRequest, len(priv), ed25519.PrivateKeySize)
	}
	buf := make([]byte, minisignSecretKeyBytes)
	defer zeroBytes(buf)
	copy(buf[0:2], minisignAlgLegacy[:])
	buf[4], buf[5] = 'B', '2'

	keynumSK := make([]byte, minisignKeynumSKBytes)
	defer zeroBytes(keynumSK)
	copy(keynumSK[0:8], keyID[:])
	copy(keynumSK[8:72], priv)

	chkInput := make([]byte, 2+8+ed25519.PrivateKeySize)
	defer zeroBytes(chkInput)
	copy(chkInput[0:2], minisignAlgLegacy[:])
	copy(chkInput[2:74], keynumSK[0:72])
	sum := blake2b.Sum256(chkInput)
	copy(keynumSK[72:104], sum[:])

	comment := "minisign secret key"
	if len(passphrase) > 0 {
		comment = "minisign encrypted secret key"
		buf[2], buf[3] = 'S', 'c'
		if _, err := io.ReadFull(rand.Reader, buf[6:38]); err != nil {
			return "", "", fmt.Errorf("minisign: generate salt: %w", err)
		}
		const (
			opsInteractive uint64 = 524288   // 2^19
			memInteractive uint64 = 16777216 // 16 MiB
		)
		binary.LittleEndian.PutUint64(buf[38:46], opsInteractive)
		binary.LittleEndian.PutUint64(buf[46:54], memInteractive)
		n, r, p, err := minisignScryptParams(opsInteractive, memInteractive)
		if err != nil {
			return "", "", err
		}
		stream, err := scrypt.Key(passphrase, buf[6:38], n, r, p, minisignKeynumSKBytes)
		if err != nil {
			return "", "", fmt.Errorf("minisign: scrypt encrypt: %w", err)
		}
		defer zeroBytes(stream)
		for i := range keynumSK {
			keynumSK[i] ^= stream[i]
		}
	}
	copy(buf[54:158], keynumSK)

	rawText = fmt.Sprintf("%s%s\n%s",
		minisignUntrustedPrefix,
		comment,
		base64.StdEncoding.EncodeToString(buf),
	)
	tauriB64 = base64.StdEncoding.EncodeToString([]byte(rawText + "\n"))
	return rawText, tauriB64, nil
}
