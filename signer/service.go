// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"

	"lux.network/crypto/mldsa"
)

// Service is the attestation-bound remote signing engine. It validates every
// SignRequest against strict binding rules and per-key policy, delegates raw
// cryptographic signing to a non-exportable SignerBackend, enforces an
// optional fail-closed AuditHook, and emits an immutable SignReceipt.
type Service struct {
	backend SignerBackend
	audit   AuditHook
	now     func() time.Time
}

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithAuditHook attaches a fail-closed audit recorder invoked before any
// signature is returned.
func WithAuditHook(hook AuditHook) ServiceOption {
	return func(s *Service) { s.audit = hook }
}

// WithClock overrides the signing timestamp source (for deterministic tests).
func WithClock(now func() time.Time) ServiceOption {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// NewService creates a remote signing Service backed by backend.
func NewService(backend SignerBackend, opts ...ServiceOption) (*Service, error) {
	if backend == nil {
		return nil, errors.New("signer: nil backend")
	}
	s := &Service{
		backend: backend,
		now:     func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// ExportKey unconditionally refuses private key export. Non-exportable signing
// keys can only be exercised remotely via Sign.
func (s *Service) ExportKey(_ context.Context, _ string) error {
	return ErrKeyNonExportable
}

// PublicKey returns public metadata for keyRef with zero private key access.
func (s *Service) PublicKey(ctx context.Context, keyRef string) (*KeyInfo, error) {
	if !ValidKeyID(keyRef) {
		return nil, fmt.Errorf("%w: invalid key_ref %q", ErrInvalidRequest, keyRef)
	}
	return s.backend.PublicKey(ctx, keyRef)
}

// ImportKey imports an existing private signing key into non-exportable
// backend custody (write-only migration), zeroizing input buffers and returning
// ONLY public KeyMetadata.
func (s *Service) ImportKey(ctx context.Context, req ImportKeyRequest) (*KeyMetadata, error) {
	return s.backend.ImportKey(ctx, req)
}

// Sign validates req, enforces key policy, delegates signing to the isolated
// non-exportable backend, runs the audit hook, and returns an immutable
// SignReceipt.
func (s *Service) Sign(ctx context.Context, req SignRequest) (*SignReceipt, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}

	info, err := s.backend.PublicKey(ctx, norm.KeyRef)
	if err != nil {
		return nil, err
	}
	if info.Disabled {
		return nil, fmt.Errorf("%w: %s", ErrKeyDisabled, info.KeyID)
	}

	alg := info.Algorithm
	if norm.Algorithm != "" && norm.Algorithm != alg {
		return nil, fmt.Errorf("%w: key %q is %s, request asked for %s", ErrAlgorithmMismatch, info.KeyID, alg, norm.Algorithm)
	}
	mode, err := ParseMode(string(norm.Mode), alg)
	if err != nil {
		return nil, err
	}
	if err := info.Policy.CheckPolicy(norm, mode); err != nil {
		return nil, err
	}

	signedAt := s.now().UTC()
	var (
		sigOut         string
		trustedComment string
	)

	switch alg {
	case AlgEd25519Minisign:
		keyID, _, err := ParseMinisignPublicKey(info.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("signer: parse minisign public key: %w", err)
		}
		var (
			primaryInput []byte
			prehashed    bool
		)
		if norm.ArtifactBLAKE2b512 != "" {
			primaryInput, err = hex.DecodeString(norm.ArtifactBLAKE2b512)
			if err != nil {
				return nil, fmt.Errorf("%w: artifact_blake2b512: %v", ErrInvalidRequest, err)
			}
			prehashed = true
		} else {
			primaryInput, err = hex.DecodeString(norm.ArtifactSHA256)
			if err != nil {
				return nil, fmt.Errorf("%w: artifact_sha256: %v", ErrInvalidRequest, err)
			}
			prehashed = false
		}

		primarySig, err := s.backend.SignRaw(ctx, info.KeyID, info.KeyVersion, alg, primaryInput, nil, false)
		if err != nil {
			return nil, err
		}
		trustedComment = BuildMinisignTrustedComment(norm, signedAt)
		globalInput := make([]byte, 0, len(primarySig)+len(trustedComment))
		globalInput = append(globalInput, primarySig...)
		globalInput = append(globalInput, trustedComment...)
		globalSig, err := s.backend.SignRaw(ctx, info.KeyID, info.KeyVersion, alg, globalInput, nil, false)
		if err != nil {
			return nil, err
		}
		_, tauriSigB64, err := FormatMinisignSignature(keyID, prehashed, primarySig, trustedComment, globalSig)
		if err != nil {
			return nil, err
		}
		sigOut = tauriSigB64

	default:
		msg, domainCtx, prehashed, err := buildSignMessage(info, norm, mode)
		if err != nil {
			return nil, err
		}
		rawSig, err := s.backend.SignRaw(ctx, info.KeyID, info.KeyVersion, alg, msg, domainCtx, prehashed)
		if err != nil {
			return nil, err
		}
		sigOut = base64.StdEncoding.EncodeToString(rawSig)
	}

	auditID, err := randomAuditID()
	if err != nil {
		return nil, fmt.Errorf("signer: generate audit id: %w", err)
	}

	receipt := &SignReceipt{
		Signature:         sigOut,
		PublicKey:         info.PublicKey,
		MinisignPublicKey: info.MinisignPublicKey,
		KeyID:             info.KeyID,
		KeyVersion:        info.KeyVersion,
		Algorithm:         alg,
		Mode:              mode,
		ArtifactSHA256:    norm.ArtifactSHA256,
		CommitSHA:         norm.CommitSHA,
		ProvenanceDigest:  norm.ProvenanceDigest,
		RepoID:            norm.RepoID,
		ReleaseVersion:    norm.ReleaseVersion,
		ApprovalID:        norm.ApprovalID,
		CallerSub:         norm.CallerSub,
		TrustedComment:    trustedComment,
		SignedAt:          signedAt,
		AuditID:           auditID,
	}

	if s.audit != nil {
		if err := s.audit(ctx, receipt); err != nil {
			return nil, fmt.Errorf("signer: audit refused receipt: %w", err)
		}
	}
	return receipt, nil
}

// Verify checks a signature using only the key's public material (zero private
// key access).
func (s *Service) Verify(ctx context.Context, req VerifyRequest) (*VerifyResult, error) {
	if !ValidKeyID(req.KeyRef) {
		return nil, fmt.Errorf("%w: invalid key_ref %q", ErrInvalidRequest, req.KeyRef)
	}
	info, err := s.backend.PublicKey(ctx, req.KeyRef)
	if err != nil {
		return nil, err
	}
	return VerifyWithKeyInfo(info, req)
}

// VerifyWithKeyInfo verifies a signature purely from public KeyInfo with no
// backend or private key access. Suitable for publish/verify pipeline stages.
func VerifyWithKeyInfo(info *KeyInfo, req VerifyRequest) (*VerifyResult, error) {
	if info == nil {
		return nil, errors.New("signer: nil key info")
	}
	alg := info.Algorithm
	if req.Algorithm != "" {
		parsed, err := ParseAlgorithm(string(req.Algorithm))
		if err != nil {
			return nil, err
		}
		if parsed != alg {
			return &VerifyResult{
				Valid:      false,
				KeyID:      info.KeyID,
				KeyVersion: info.KeyVersion,
				Algorithm:  alg,
				Reason:     "algorithm mismatch",
			}, nil
		}
	}
	mode, err := ParseMode(string(req.Mode), alg)
	if err != nil {
		return nil, err
	}
	if req.Signature == "" {
		return nil, fmt.Errorf("%w: signature is required", ErrInvalidRequest)
	}

	ver := info.KeyVersion
	if req.KeyVersion != 0 {
		ver = req.KeyVersion
	}

	var sha256Bytes []byte
	var sha256Hex string
	if req.ArtifactSHA256 != "" {
		sha256Hex, err = normalizeHexBytes(req.ArtifactSHA256, 32)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact_sha256 must be 64 hex chars", ErrInvalidRequest)
		}
		sha256Bytes, _ = hex.DecodeString(sha256Hex)
	}

	var sha384Hex string
	if req.ArtifactSHA384 != "" {
		sha384Hex, err = normalizeHexBytes(req.ArtifactSHA384, 48)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact_sha384 must be 96 hex chars", ErrInvalidRequest)
		}
	}

	var blake2bBytes []byte
	if req.ArtifactBLAKE2b512 != "" {
		b2Hex, err := normalizeHexBytes(req.ArtifactBLAKE2b512, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact_blake2b512 must be 128 hex chars", ErrInvalidRequest)
		}
		blake2bBytes, _ = hex.DecodeString(b2Hex)
	}

	if alg == AlgEd25519Minisign {
		tc, ok, err := VerifyMinisignSignature(info.PublicKey, req.Signature, req.ArtifactData, blake2bBytes, sha256Bytes)
		if err != nil {
			return &VerifyResult{
				Valid:      false,
				KeyID:      info.KeyID,
				KeyVersion: ver,
				Algorithm:  alg,
				Reason:     err.Error(),
			}, nil
		}
		return &VerifyResult{
			Valid:          ok,
			KeyID:          info.KeyID,
			KeyVersion:     ver,
			Algorithm:      alg,
			TrustedComment: tc,
		}, nil
	}

	rawSig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		return &VerifyResult{
			Valid:      false,
			KeyID:      info.KeyID,
			KeyVersion: ver,
			Algorithm:  alg,
			Reason:     "invalid base64 signature",
		}, nil
	}

	if sha256Hex == "" {
		return nil, fmt.Errorf("%w: artifact_sha256 is required", ErrInvalidRequest)
	}

	synthReq := SignRequest{
		KeyRef:           info.KeyID,
		Algorithm:        alg,
		Mode:             mode,
		ArtifactSHA256:   sha256Hex,
		ArtifactSHA384:   sha384Hex,
		RepoID:           req.RepoID,
		CommitSHA:        req.CommitSHA,
		ProvenanceDigest: req.ProvenanceDigest,
		ReleaseVersion:   req.ReleaseVersion,
		ApprovalID:       req.ApprovalID,
		CallerSub:        req.CallerSub,
		WorkflowRef:      req.WorkflowRef,
		WorkflowSHA:      req.WorkflowSHA,
	}
	if mode == ModeEnvelope {
		synthReq, err = synthReq.ValidateAndNormalize()
		if err != nil {
			return nil, err
		}
	}
	infoForVer := *info
	infoForVer.KeyVersion = ver
	msg, domainCtx, prehashed, err := buildSignMessage(&infoForVer, synthReq, mode)
	if err != nil {
		return nil, err
	}

	ok, err := verifyRawSignature(info, msg, domainCtx, prehashed, rawSig)
	if err != nil {
		return &VerifyResult{
			Valid:      false,
			KeyID:      info.KeyID,
			KeyVersion: ver,
			Algorithm:  alg,
			Reason:     err.Error(),
		}, nil
	}
	return &VerifyResult{
		Valid:      ok,
		KeyID:      info.KeyID,
		KeyVersion: ver,
		Algorithm:  alg,
	}, nil
}

func buildSignMessage(info *KeyInfo, req SignRequest, mode SignMode) (msg []byte, domainCtx []byte, prehashed bool, err error) {
	switch mode {
	case ModeEnvelope:
		env := CanonicalEnvelope{
			Domain:           EnvelopeDomain,
			KeyID:            info.KeyID,
			KeyVersion:       info.KeyVersion,
			Algorithm:        info.Algorithm,
			ArtifactSHA256:   req.ArtifactSHA256,
			RepoID:           req.RepoID,
			CommitSHA:        req.CommitSHA,
			ProvenanceDigest: req.ProvenanceDigest,
			ReleaseVersion:   req.ReleaseVersion,
			ApprovalID:       req.ApprovalID,
			CallerSub:        req.CallerSub,
			WorkflowRef:      req.WorkflowRef,
			WorkflowSHA:      req.WorkflowSHA,
		}
		b, err := env.Encode()
		if err != nil {
			return nil, nil, false, err
		}
		return b, []byte(EnvelopeDomain), false, nil

	case ModeDigest:
		d256, err := hex.DecodeString(req.ArtifactSHA256)
		if err != nil || len(d256) != 32 {
			return nil, nil, false, fmt.Errorf("%w: artifact_sha256", ErrInvalidRequest)
		}
		switch info.Algorithm {
		case AlgECDSAP256:
			// Cosign / Sigstore compatible: ECDSA P-256 signs the 32-byte SHA-256 digest directly.
			return d256, nil, true, nil
		case AlgECDSAP384:
			if req.ArtifactSHA384 != "" {
				d384, err := hex.DecodeString(req.ArtifactSHA384)
				if err != nil || len(d384) != 48 {
					return nil, nil, false, fmt.Errorf("%w: artifact_sha384", ErrInvalidRequest)
				}
				return d384, nil, true, nil
			}
			// Derive deterministic SHA-384 over the verified 32-byte artifact digest.
			sum := sha512.Sum384(d256)
			return sum[:], nil, true, nil
		case AlgEd25519:
			return d256, nil, false, nil
		case AlgMLDSA65:
			return d256, []byte(DigestDomain), false, nil
		default:
			return nil, nil, false, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, info.Algorithm)
		}

	default:
		return nil, nil, false, fmt.Errorf("%w: unsupported mode %q", ErrInvalidRequest, mode)
	}
}

func verifyRawSignature(info *KeyInfo, msg, domainCtx []byte, prehashed bool, sig []byte) (bool, error) {
	switch info.Algorithm {
	case AlgEd25519:
		pub, err := base64.StdEncoding.DecodeString(info.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return false, errors.New("invalid ed25519 public key")
		}
		return ed25519.Verify(ed25519.PublicKey(pub), msg, sig), nil

	case AlgECDSAP256:
		pub, err := parseECDSAPublic(info.PublicKey, elliptic.P256())
		if err != nil {
			return false, err
		}
		var digest []byte
		if prehashed {
			if len(msg) != sha256.Size {
				return false, errors.New("invalid sha256 digest length")
			}
			digest = msg
		} else {
			sum := sha256.Sum256(msg)
			digest = sum[:]
		}
		return ecdsa.VerifyASN1(pub, digest, sig), nil

	case AlgECDSAP384:
		pub, err := parseECDSAPublic(info.PublicKey, elliptic.P384())
		if err != nil {
			return false, err
		}
		var digest []byte
		if prehashed {
			if len(msg) != sha512.Size384 {
				return false, errors.New("invalid sha384 digest length")
			}
			digest = msg
		} else {
			sum := sha512.Sum384(msg)
			digest = sum[:]
		}
		return ecdsa.VerifyASN1(pub, digest, sig), nil

	case AlgMLDSA65:
		pubBytes, err := base64.StdEncoding.DecodeString(info.PublicKey)
		if err != nil {
			return false, errors.New("invalid ml-dsa-65 public key encoding")
		}
		pub, err := mldsa.PublicKeyFromBytes(pubBytes, mldsa.MLDSA65)
		if err != nil {
			return false, fmt.Errorf("invalid ml-dsa-65 public key: %w", err)
		}
		return pub.VerifySignatureCtx(msg, sig, domainCtx), nil

	default:
		return false, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, info.Algorithm)
	}
}

func parseECDSAPublic(pemStr string, wantCurve elliptic.Curve) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	anyPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SPKI public key: %w", err)
	}
	pub, ok := anyPub.(*ecdsa.PublicKey)
	if !ok || pub.Curve != wantCurve {
		return nil, errors.New("ECDSA public key curve mismatch")
	}
	return pub, nil
}

func randomAuditID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
