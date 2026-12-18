// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"lux.network/crypto/mldsa"
)

const sealedMasterKeyLen = 32

// SealedRecord is the at-rest encrypted representation of a non-exportable
// signing key. Plaintext private key material is NEVER persisted and NEVER
// exposed outside SignRaw.
type SealedRecord struct {
	Info       KeyInfo `json:"info"`
	WrappedDEK []byte  `json:"wrapped_dek"` // AES-256-GCM(masterKey, dek, AAD)
	Ciphertext []byte  `json:"ciphertext"`  // AES-256-GCM(dek, rawPrivKey, AAD)
}

// KeyPersistence is an optional durable storage hook for SealedBackend (e.g.,
// per-org SQLite or ZapDB). Only already-sealed records (with AES-256-GCM
// wrapped DEKs and ciphertext) are ever handed to persistence.
type KeyPersistence interface {
	PutSealedKey(ctx context.Context, keyID string, blob []byte) error
	GetSealedKey(ctx context.Context, keyID string) ([]byte, error)
}

// SealedBackend is a non-exportable software custody SignerBackend that seals
// every private key at rest with a fresh per-key AES-256-GCM DEK wrapped by
// the 32-byte master key and bound via AAD to (keyID, version, algorithm,
// "non-exportable").
//
// Zero export method exists on SealedBackend. Every private key buffer is
// zeroized immediately after sealing, immediately after signing, and on Close.
type SealedBackend struct {
	mu        sync.RWMutex
	masterKey []byte
	persist   KeyPersistence
	keys      map[string]*SealedRecord
	closed    bool
}

var _ SignerBackend = (*SealedBackend)(nil)

// StoreBackend is an alias for SealedBackend (the store-persisted non-exportable
// SignerBackend implementation).
type StoreBackend = SealedBackend

// NewSealedBackend creates a non-exportable sealed-at-rest backend.
// persist may be nil for in-memory sealed custody (tests / ephemeral).
func NewSealedBackend(masterKey []byte, persist KeyPersistence) (*SealedBackend, error) {
	if len(masterKey) != sealedMasterKeyLen {
		return nil, ErrMasterKey
	}
	mk := make([]byte, sealedMasterKeyLen)
	copy(mk, masterKey)
	return &SealedBackend{
		masterKey: mk,
		persist:   persist,
		keys:      make(map[string]*SealedRecord),
	}, nil
}

// GenerateKey generates a new non-exportable keypair inside the KMS boundary,
// seals the private material immediately, zeroes plaintext bytes, and returns
// only the public KeyInfo.
func (b *SealedBackend) GenerateKey(ctx context.Context, spec KeySpec) (*KeyInfo, error) {
	if !ValidKeyID(spec.KeyID) {
		return nil, fmt.Errorf("%w: invalid key_id %q", ErrInvalidRequest, spec.KeyID)
	}
	alg, err := ParseAlgorithm(string(spec.Algorithm))
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}
	if _, exists := b.keys[spec.KeyID]; exists {
		return nil, fmt.Errorf("%w: %s", ErrKeyExists, spec.KeyID)
	}
	if b.persist != nil {
		if existing, err := b.persist.GetSealedKey(ctx, spec.KeyID); err == nil && len(existing) > 0 {
			return nil, fmt.Errorf("%w: %s", ErrKeyExists, spec.KeyID)
		}
	}

	rawPriv, info, err := generateKeyMaterial(spec.KeyID, 1, alg, spec.Policy)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(rawPriv)

	rec, err := b.sealRecord(info, rawPriv)
	if err != nil {
		return nil, err
	}

	if b.persist != nil {
		blob, err := json.Marshal(rec)
		if err != nil {
			return nil, fmt.Errorf("signer: marshal sealed record: %w", err)
		}
		if err := b.persist.PutSealedKey(ctx, spec.KeyID, blob); err != nil {
			return nil, fmt.Errorf("signer: persist sealed key: %w", err)
		}
	}
	b.keys[spec.KeyID] = cloneSealedRecord(rec)
	out := rec.Info
	return &out, nil
}

// ImportKey imports an existing private signing key into non-exportable KMS
// custody (write-only migration). All private key and passphrase input buffers
// are zeroized immediately after sealing into per-key AES-256-GCM custody with
// AAD binding. Returns ONLY public KeyMetadata (NEVER private material).
//
// Refuses overwriting an existing KeyID unless req.Rotate is true, in which
// case KeyVersion increments (v -> v+1) and Algorithm must match the existing
// key.
func (b *SealedBackend) ImportKey(ctx context.Context, req ImportKeyRequest) (*KeyMetadata, error) {
	defer zeroBytes(req.PrivateKey)
	defer zeroBytes(req.Passphrase)

	if !ValidKeyID(req.KeyID) {
		return nil, fmt.Errorf("%w: invalid key_id %q", ErrInvalidRequest, req.KeyID)
	}
	alg, err := ParseAlgorithm(string(req.Algorithm))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(req.PrivateKey)) == 0 {
		return nil, fmt.Errorf("%w: private_key is required", ErrInvalidRequest)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}

	version := uint32(1)
	existing, err := b.loadLocked(ctx, req.KeyID)
	switch {
	case err == nil:
		if !req.Rotate {
			return nil, fmt.Errorf("%w: %s", ErrKeyExists, req.KeyID)
		}
		if existing.Info.Algorithm != alg {
			return nil, fmt.Errorf("%w: cannot rotate %s key %q to %s", ErrAlgorithmMismatch, existing.Info.Algorithm, req.KeyID, alg)
		}
		version = existing.Info.KeyVersion + 1
	case errors.Is(err, ErrKeyNotFound):
		// Fresh import at version 1.
	default:
		return nil, err
	}

	rawPriv, info, err := importKeyMaterial(req.KeyID, version, alg, req.PrivateKey, req.Passphrase, req.MinisignKeyID, req.Policy)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(rawPriv)

	rec, err := b.sealRecord(info, rawPriv)
	if err != nil {
		return nil, err
	}

	if b.persist != nil {
		blob, err := json.Marshal(rec)
		if err != nil {
			return nil, fmt.Errorf("signer: marshal sealed record: %w", err)
		}
		if err := b.persist.PutSealedKey(ctx, req.KeyID, blob); err != nil {
			return nil, fmt.Errorf("signer: persist sealed key: %w", err)
		}
	}
	b.keys[req.KeyID] = cloneSealedRecord(rec)
	out := rec.Info
	return &out, nil
}

// SetPolicy updates the signing policy on an existing non-exportable key.
func (b *SealedBackend) SetPolicy(ctx context.Context, keyID string, policy KeyPolicy) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClosed
	}
	rec, err := b.loadLocked(ctx, keyID)
	if err != nil {
		return err
	}
	rec.Info.Policy = policy
	rec.Info.NonExportable = true
	if b.persist != nil {
		blob, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.persist.PutSealedKey(ctx, keyID, blob); err != nil {
			return err
		}
	}
	b.keys[keyID] = cloneSealedRecord(rec)
	return nil
}

// DisableKey permanently or temporarily disables a key from signing.
func (b *SealedBackend) DisableKey(ctx context.Context, keyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClosed
	}
	rec, err := b.loadLocked(ctx, keyID)
	if err != nil {
		return err
	}
	rec.Info.Disabled = true
	if b.persist != nil {
		blob, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.persist.PutSealedKey(ctx, keyID, blob); err != nil {
			return err
		}
	}
	b.keys[keyID] = cloneSealedRecord(rec)
	return nil
}

// PublicKey returns public metadata for keyID. Zero private material is read
// or unsealed.
func (b *SealedBackend) PublicKey(ctx context.Context, keyID string) (*KeyInfo, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrClosed
	}
	if rec, ok := b.keys[keyID]; ok {
		info := rec.Info
		b.mu.RUnlock()
		return &info, nil
	}
	b.mu.RUnlock()

	if b.persist == nil {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}
	rec, err := b.loadLocked(ctx, keyID)
	if err != nil {
		return nil, err
	}
	info := rec.Info
	return &info, nil
}

// SignRaw unseals the non-exportable private key into an ephemeral buffer,
// produces the raw signature, and immediately zeroizes the private key bytes.
func (b *SealedBackend) SignRaw(ctx context.Context, keyID string, version uint32, alg Algorithm, message []byte, domainCtx []byte, prehashed bool) ([]byte, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrClosed
	}
	rec, ok := b.keys[keyID]
	var recCopy *SealedRecord
	var mkCopy []byte
	if ok {
		recCopy = cloneSealedRecord(rec)
		mkCopy = make([]byte, len(b.masterKey))
		copy(mkCopy, b.masterKey)
	}
	b.mu.RUnlock()

	if !ok {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return nil, ErrClosed
		}
		loaded, err := b.loadLocked(ctx, keyID)
		if err != nil {
			b.mu.Unlock()
			return nil, err
		}
		recCopy = cloneSealedRecord(loaded)
		mkCopy = make([]byte, len(b.masterKey))
		copy(mkCopy, b.masterKey)
		b.mu.Unlock()
	}
	defer zeroBytes(mkCopy)

	if recCopy.Info.Disabled {
		return nil, fmt.Errorf("%w: %s", ErrKeyDisabled, keyID)
	}
	if recCopy.Info.Algorithm != alg {
		return nil, fmt.Errorf("%w: key %q is %s, got %s", ErrAlgorithmMismatch, keyID, recCopy.Info.Algorithm, alg)
	}
	if version != 0 && recCopy.Info.KeyVersion != version {
		return nil, fmt.Errorf("%w: key %q version mismatch (want %d, have %d)", ErrInvalidRequest, keyID, version, recCopy.Info.KeyVersion)
	}

	rawPriv, err := openRecord(mkCopy, recCopy)
	if err != nil {
		return nil, fmt.Errorf("signer: unseal key %q: %w", keyID, err)
	}
	defer zeroBytes(rawPriv)

	return signWithRawKey(alg, rawPriv, message, domainCtx, prehashed)
}

// Close zeroizes the master key and all in-memory sealed records.
func (b *SealedBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	zeroBytes(b.masterKey)
	for k, rec := range b.keys {
		zeroBytes(rec.WrappedDEK)
		zeroBytes(rec.Ciphertext)
		delete(b.keys, k)
	}
	return nil
}

func (b *SealedBackend) loadLocked(ctx context.Context, keyID string) (*SealedRecord, error) {
	if rec, ok := b.keys[keyID]; ok {
		return rec, nil
	}
	if b.persist == nil {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}
	blob, err := b.persist.GetSealedKey(ctx, keyID)
	if err != nil {
		if errors.Is(err, ErrKeyNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
		}
		return nil, err
	}
	var rec SealedRecord
	if err := json.Unmarshal(blob, &rec); err != nil {
		return nil, fmt.Errorf("signer: decode sealed key %q: %w", keyID, err)
	}
	rec.Info.NonExportable = true
	b.keys[keyID] = &rec
	return &rec, nil
}

func keyAAD(keyID string, version uint32, alg Algorithm) []byte {
	return []byte(fmt.Sprintf("hanzo:kms:signer:v1|%s|%d|%s|non-exportable", keyID, version, alg))
}

func (b *SealedBackend) sealRecord(info KeyInfo, rawPriv []byte) (*SealedRecord, error) {
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("signer: generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	aad := keyAAD(info.KeyID, info.KeyVersion, info.Algorithm)
	wrappedDEK, err := sealGCM(b.masterKey, dek, aad)
	if err != nil {
		return nil, fmt.Errorf("signer: wrap DEK: %w", err)
	}
	ciphertext, err := sealGCM(dek, rawPriv, aad)
	if err != nil {
		return nil, fmt.Errorf("signer: seal key: %w", err)
	}
	return &SealedRecord{
		Info:       info,
		WrappedDEK: wrappedDEK,
		Ciphertext: ciphertext,
	}, nil
}

func openRecord(masterKey []byte, rec *SealedRecord) ([]byte, error) {
	aad := keyAAD(rec.Info.KeyID, rec.Info.KeyVersion, rec.Info.Algorithm)
	dek, err := openGCM(masterKey, rec.WrappedDEK, aad)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dek)
	return openGCM(dek, rec.Ciphertext, aad)
}

func sealGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openGCM(key, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns+gcm.Overhead() {
		return nil, errors.New("sealed ciphertext truncated")
	}
	return gcm.Open(nil, sealed[:ns], sealed[ns:], aad)
}

func generateKeyMaterial(keyID string, version uint32, alg Algorithm, policy KeyPolicy) ([]byte, KeyInfo, error) {
	now := time.Now().UTC()
	info := KeyInfo{
		KeyID:         keyID,
		KeyVersion:    version,
		Algorithm:     alg,
		NonExportable: true,
		Policy:        policy,
		CreatedAt:     now,
	}

	switch alg {
	case AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, KeyInfo{}, fmt.Errorf("signer: generate ed25519: %w", err)
		}
		info.PublicKey = base64.StdEncoding.EncodeToString(pub)
		info.Fingerprint = publicKeyFingerprint(pub)
		raw := make([]byte, len(priv))
		copy(raw, priv)
		zeroBytes(priv)
		return raw, info, nil

	case AlgEd25519Minisign:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, KeyInfo{}, fmt.Errorf("signer: generate ed25519-minisign: %w", err)
		}
		msID := MinisignKeyID(pub)
		rawPubText, tauriPubB64 := FormatMinisignPublicKey(msID, pub)
		info.PublicKey = tauriPubB64
		info.Fingerprint = publicKeyFingerprint(MinisignPublicKeyPayload(msID, pub))
		info.MinisignKeyID = MinisignKeyIDHex(msID)
		info.MinisignPublicKey = rawPubText
		raw := make([]byte, len(priv))
		copy(raw, priv)
		zeroBytes(priv)
		return raw, info, nil

	case AlgECDSAP256:
		return generateECDSAKey(elliptic.P256(), info)

	case AlgECDSAP384:
		return generateECDSAKey(elliptic.P384(), info)

	case AlgMLDSA65:
		priv, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		if err != nil {
			return nil, KeyInfo{}, fmt.Errorf("signer: generate ml-dsa-65: %w", err)
		}
		defer priv.Zeroize()
		pubBytes := priv.PublicKey.Bytes()
		info.PublicKey = base64.StdEncoding.EncodeToString(pubBytes)
		info.Fingerprint = publicKeyFingerprint(pubBytes)
		raw := priv.Bytes()
		return raw, info, nil

	default:
		return nil, KeyInfo{}, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func generateECDSAKey(curve elliptic.Curve, info KeyInfo) ([]byte, KeyInfo, error) {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, KeyInfo{}, fmt.Errorf("signer: generate %s: %w", info.Algorithm, err)
	}
	defer zeroECDSA(priv)

	return marshalECDSAKeyMaterial(priv, info)
}

func marshalECDSAKeyMaterial(priv *ecdsa.PrivateKey, info KeyInfo) ([]byte, KeyInfo, error) {
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, KeyInfo{}, fmt.Errorf("signer: marshal public key: %w", err)
	}
	info.PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	info.Fingerprint = publicKeyFingerprint(spki)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, KeyInfo{}, fmt.Errorf("signer: marshal private key: %w", err)
	}
	return pkcs8, info, nil
}

func publicKeyFingerprint(pubBytes []byte) string {
	sum := sha256.Sum256(pubBytes)
	return hex.EncodeToString(sum[:])
}

func importKeyMaterial(keyID string, version uint32, alg Algorithm, privInput, passphrase []byte, minisignKeyIDHex string, policy KeyPolicy) ([]byte, KeyInfo, error) {
	now := time.Now().UTC()
	info := KeyInfo{
		KeyID:         keyID,
		KeyVersion:    version,
		Algorithm:     alg,
		NonExportable: true,
		Policy:        policy,
		CreatedAt:     now,
	}

	switch alg {
	case AlgEd25519:
		priv, err := parseImportedEd25519(privInput)
		if err != nil {
			return nil, KeyInfo{}, err
		}
		pub := priv.Public().(ed25519.PublicKey)
		info.PublicKey = base64.StdEncoding.EncodeToString(pub)
		info.Fingerprint = publicKeyFingerprint(pub)
		return priv, info, nil

	case AlgEd25519Minisign:
		var (
			msID [8]byte
			priv ed25519.PrivateKey
			err  error
		)
		if isMinisignPrivateKeyFormat(privInput) {
			msID, priv, err = ParseMinisignPrivateKey(privInput, passphrase)
			if err != nil {
				return nil, KeyInfo{}, err
			}
		} else {
			priv, err = parseImportedEd25519(privInput)
			if err != nil {
				return nil, KeyInfo{}, err
			}
			pub := priv.Public().(ed25519.PublicKey)
			if strings.TrimSpace(minisignKeyIDHex) != "" {
				msID, err = ParseMinisignKeyIDHex(minisignKeyIDHex)
				if err != nil {
					zeroBytes(priv)
					return nil, KeyInfo{}, err
				}
			} else {
				msID = MinisignKeyID(pub)
			}
		}
		pub := priv.Public().(ed25519.PublicKey)
		rawPubText, tauriPubB64 := FormatMinisignPublicKey(msID, pub)
		info.PublicKey = tauriPubB64
		info.Fingerprint = publicKeyFingerprint(MinisignPublicKeyPayload(msID, pub))
		info.MinisignKeyID = MinisignKeyIDHex(msID)
		info.MinisignPublicKey = rawPubText
		return priv, info, nil

	case AlgECDSAP256:
		priv, err := parseImportedECDSA(privInput, elliptic.P256())
		if err != nil {
			return nil, KeyInfo{}, err
		}
		defer zeroECDSA(priv)
		return marshalECDSAKeyMaterial(priv, info)

	case AlgECDSAP384:
		priv, err := parseImportedECDSA(privInput, elliptic.P384())
		if err != nil {
			return nil, KeyInfo{}, err
		}
		defer zeroECDSA(priv)
		return marshalECDSAKeyMaterial(priv, info)

	case AlgMLDSA65:
		rawPriv, pubBytes, err := parseImportedMLDSA65(privInput)
		if err != nil {
			return nil, KeyInfo{}, err
		}
		info.PublicKey = base64.StdEncoding.EncodeToString(pubBytes)
		info.Fingerprint = publicKeyFingerprint(pubBytes)
		return rawPriv, info, nil

	default:
		return nil, KeyInfo{}, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func parseImportedEd25519(input []byte) (ed25519.PrivateKey, error) {
	if len(input) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(input), nil
	}
	if len(input) == ed25519.PrivateKeySize {
		return validateExpandedEd25519(input)
	}

	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty ed25519 private key", ErrInvalidRequest)
	}

	if block, _ := pem.Decode(trimmed); block != nil {
		defer zeroBytes(block.Bytes)
		return parseEd25519PKCS8(block.Bytes)
	}

	// Try raw PKCS#8 DER.
	if priv, err := parseEd25519PKCS8(trimmed); err == nil {
		return priv, nil
	}

	// Try hex encoding (64 hex chars = 32-byte seed, 128 hex chars = 64-byte key).
	if len(trimmed) == ed25519.SeedSize*2 || len(trimmed) == ed25519.PrivateKeySize*2 {
		buf := make([]byte, hex.DecodedLen(len(trimmed)))
		defer zeroBytes(buf)
		if n, err := hex.Decode(buf, trimmed); err == nil {
			if n == ed25519.SeedSize {
				return ed25519.NewKeyFromSeed(buf[:n]), nil
			}
			if n == ed25519.PrivateKeySize {
				return validateExpandedEd25519(buf[:n])
			}
		}
	}

	// Try base64 encoding (32-byte seed, 64-byte key, or PKCS#8 DER).
	if decoded, err := decodeBase64Flexible(trimmed); err == nil {
		defer zeroBytes(decoded)
		switch len(decoded) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(decoded), nil
		case ed25519.PrivateKeySize:
			return validateExpandedEd25519(decoded)
		default:
			if priv, err := parseEd25519PKCS8(decoded); err == nil {
				return priv, nil
			}
		}
	}

	return nil, fmt.Errorf("%w: invalid ed25519 private key format", ErrInvalidRequest)
}

func validateExpandedEd25519(raw []byte) (ed25519.PrivateKey, error) {
	derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived[ed25519.SeedSize:], raw[ed25519.SeedSize:]) != 1 {
		zeroBytes(derived)
		return nil, fmt.Errorf("%w: ed25519 expanded key public half does not match seed", ErrInvalidRequest)
	}
	return derived, nil
}

func parseEd25519PKCS8(der []byte) (ed25519.PrivateKey, error) {
	anyKey, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := anyKey.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS#8 key is not ed25519", ErrInvalidRequest)
	}
	out := make(ed25519.PrivateKey, len(priv))
	copy(out, priv)
	zeroBytes(priv)
	return out, nil
}

func parseImportedECDSA(input []byte, wantCurve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	var (
		scalarLen int
		ecdhCurve ecdh.Curve
	)
	switch wantCurve {
	case elliptic.P256():
		scalarLen = 32
		ecdhCurve = ecdh.P256()
	case elliptic.P384():
		scalarLen = 48
		ecdhCurve = ecdh.P384()
	default:
		return nil, fmt.Errorf("%w: unsupported ECDSA curve", ErrUnsupportedAlgorithm)
	}

	// Raw scalar bytes.
	if len(input) == scalarLen {
		return ecdsaFromScalar(input, ecdhCurve, wantCurve)
	}

	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty ECDSA private key", ErrInvalidRequest)
	}

	// PEM encoded PKCS#8 or SEC1 EC PRIVATE KEY.
	if block, _ := pem.Decode(trimmed); block != nil {
		defer zeroBytes(block.Bytes)
		return parseECDSADER(block.Bytes, wantCurve)
	}

	// Raw DER (PKCS#8 or SEC1).
	if priv, err := parseECDSADER(trimmed, wantCurve); err == nil {
		return priv, nil
	}

	// Hex-encoded raw scalar.
	if len(trimmed) == scalarLen*2 {
		buf := make([]byte, scalarLen)
		defer zeroBytes(buf)
		if n, err := hex.Decode(buf, trimmed); err == nil && n == scalarLen {
			return ecdsaFromScalar(buf, ecdhCurve, wantCurve)
		}
	}

	// Base64-encoded scalar or DER.
	if decoded, err := decodeBase64Flexible(trimmed); err == nil {
		defer zeroBytes(decoded)
		if len(decoded) == scalarLen {
			return ecdsaFromScalar(decoded, ecdhCurve, wantCurve)
		}
		if priv, err := parseECDSADER(decoded, wantCurve); err == nil {
			return priv, nil
		}
	}

	return nil, fmt.Errorf("%w: invalid ECDSA private key format", ErrInvalidRequest)
}

func parseECDSADER(der []byte, wantCurve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	if anyKey, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		priv, ok := anyKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: PKCS#8 private key is not ECDSA", ErrInvalidRequest)
		}
		if priv.Curve != wantCurve {
			zeroECDSA(priv)
			return nil, fmt.Errorf("%w: ECDSA curve mismatch", ErrAlgorithmMismatch)
		}
		return priv, nil
	}
	priv, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ECDSA private key: %v", ErrInvalidRequest, err)
	}
	if priv.Curve != wantCurve {
		zeroECDSA(priv)
		return nil, fmt.Errorf("%w: ECDSA curve mismatch", ErrAlgorithmMismatch)
	}
	return priv, nil
}

func ecdsaFromScalar(scalar []byte, curve ecdh.Curve, wantCurve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	ek, err := curve.NewPrivateKey(scalar)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ECDSA private scalar: %v", ErrInvalidRequest, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		return nil, fmt.Errorf("signer: convert ECDSA scalar: %w", err)
	}
	defer zeroBytes(der)
	return parseECDSADER(der, wantCurve)
}

func parseImportedMLDSA65(input []byte) ([]byte, []byte, error) {
	tryRaw := func(raw []byte) ([]byte, []byte, error) {
		priv, err := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, raw)
		if err != nil {
			return nil, nil, err
		}
		defer priv.Zeroize()
		pubBytes := priv.PublicKey.Bytes()
		canonical := priv.Bytes()
		return canonical, pubBytes, nil
	}

	if canonical, pub, err := tryRaw(input); err == nil {
		return canonical, pub, nil
	}

	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, nil, fmt.Errorf("%w: empty ml-dsa-65 private key", ErrInvalidRequest)
	}

	if decoded, err := decodeBase64Flexible(trimmed); err == nil {
		defer zeroBytes(decoded)
		if canonical, pub, err := tryRaw(decoded); err == nil {
			return canonical, pub, nil
		}
	}

	if len(trimmed)%2 == 0 {
		buf := make([]byte, hex.DecodedLen(len(trimmed)))
		defer zeroBytes(buf)
		if n, err := hex.Decode(buf, trimmed); err == nil {
			if canonical, pub, err := tryRaw(buf[:n]); err == nil {
				return canonical, pub, nil
			}
		}
	}

	return nil, nil, fmt.Errorf("%w: invalid ml-dsa-65 private key format", ErrInvalidRequest)
}

func decodeBase64Flexible(b []byte) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out := make([]byte, enc.DecodedLen(len(b)))
		n, err := enc.Decode(out, b)
		if err == nil {
			res := make([]byte, n)
			copy(res, out[:n])
			zeroBytes(out)
			return res, nil
		}
		zeroBytes(out)
	}
	return nil, errors.New("invalid base64")
}

func signWithRawKey(alg Algorithm, rawPriv, message, domainCtx []byte, prehashed bool) ([]byte, error) {
	switch alg {
	case AlgEd25519, AlgEd25519Minisign:
		if len(rawPriv) != ed25519.PrivateKeySize {
			return nil, errors.New("signer: corrupted ed25519 key material")
		}
		priv := ed25519.PrivateKey(rawPriv)
		return ed25519.Sign(priv, message), nil

	case AlgECDSAP256:
		priv, err := parseECDSAPrivate(rawPriv, elliptic.P256())
		if err != nil {
			return nil, err
		}
		defer zeroECDSA(priv)
		var digest []byte
		if prehashed {
			if len(message) != sha256.Size {
				return nil, fmt.Errorf("signer: ecdsa-p256 prehashed digest must be %d bytes, got %d", sha256.Size, len(message))
			}
			digest = message
		} else {
			sum := sha256.Sum256(message)
			digest = sum[:]
		}
		return ecdsa.SignASN1(rand.Reader, priv, digest)

	case AlgECDSAP384:
		priv, err := parseECDSAPrivate(rawPriv, elliptic.P384())
		if err != nil {
			return nil, err
		}
		defer zeroECDSA(priv)
		var digest []byte
		if prehashed {
			if len(message) != sha512.Size384 {
				return nil, fmt.Errorf("signer: ecdsa-p384 prehashed digest must be %d bytes, got %d", sha512.Size384, len(message))
			}
			digest = message
		} else {
			sum := sha512.Sum384(message)
			digest = sum[:]
		}
		return ecdsa.SignASN1(rand.Reader, priv, digest)

	case AlgMLDSA65:
		priv, err := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, rawPriv)
		if err != nil {
			return nil, fmt.Errorf("signer: parse ml-dsa-65 key: %w", err)
		}
		defer priv.Zeroize()
		return priv.SignCtx(rand.Reader, message, domainCtx)

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func parseECDSAPrivate(raw []byte, wantCurve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	anyKey, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("signer: parse PKCS8 private key: %w", err)
	}
	priv, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != wantCurve {
		return nil, errors.New("signer: private key curve mismatch")
	}
	return priv, nil
}

func cloneSealedRecord(r *SealedRecord) *SealedRecord {
	if r == nil {
		return nil
	}
	cp := *r
	cp.WrappedDEK = append([]byte(nil), r.WrappedDEK...)
	cp.Ciphertext = append([]byte(nil), r.Ciphertext...)
	return &cp
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func zeroECDSA(priv *ecdsa.PrivateKey) {
	if priv != nil && priv.D != nil {
		priv.D.SetInt64(0)
	}
}
