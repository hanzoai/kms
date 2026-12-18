// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func testMasterKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand master key: %v", err)
	}
	return k
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha384Hex(data []byte) string {
	sum := sha512.Sum384(data)
	return hex.EncodeToString(sum[:])
}

func blake2b512Hex(data []byte) string {
	sum := blake2b.Sum512(data)
	return hex.EncodeToString(sum[:])
}

func validSignRequest(keyRef string, artifact []byte) SignRequest {
	return SignRequest{
		KeyRef:           keyRef,
		ArtifactSHA256:   sha256Hex(artifact),
		RepoID:           "hanzoai/desktop",
		CommitSHA:        "0123456789abcdef0123456789abcdef01234567",
		ProvenanceDigest: sha256Hex([]byte("slsa-provenance-v1-statement")),
		ReleaseVersion:   "v2.4.1",
		ApprovalID:       "appr-2026-001",
		CallerSub:        "repo:hanzoai/desktop:ref:refs/tags/v2.4.1",
		WorkflowRef:      "hanzoai/desktop/.github/workflows/release.yml",
		WorkflowSHA:      "fedcba9876543210fedcba9876543210fedcba98",
	}
}

func TestEd25519EnvelopeAndDigestRoundtrip(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()

	info, err := backend.GenerateKey(ctx, KeySpec{
		KeyID:     "release-ed25519",
		Algorithm: AlgEd25519,
		Policy: KeyPolicy{
			AllowedRepos: []string{"hanzoai/desktop"},
		},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if !info.NonExportable || info.KeyVersion != 1 || info.Algorithm != AlgEd25519 {
		t.Fatalf("unexpected KeyInfo: %+v", info)
	}

	var audited atomic.Int32
	svc, err := NewService(backend, WithAuditHook(func(_ context.Context, r *SignReceipt) error {
		if r.AuditID == "" || r.Signature == "" || r.PublicKey == "" {
			return errors.New("incomplete receipt")
		}
		audited.Add(1)
		return nil
	}))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	artifact := []byte("hanzo-desktop-binary-payload-v2.4.1")
	req := validSignRequest("release-ed25519", artifact)

	// 1. Default envelope mode.
	receipt, err := svc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign(envelope): %v", err)
	}
	if receipt.Mode != ModeEnvelope || receipt.AuditID == "" || audited.Load() != 1 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}

	res, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:           "release-ed25519",
		Signature:        receipt.Signature,
		Mode:             ModeEnvelope,
		ArtifactSHA256:   req.ArtifactSHA256,
		RepoID:           req.RepoID,
		CommitSHA:        req.CommitSHA,
		ProvenanceDigest: req.ProvenanceDigest,
		ReleaseVersion:   req.ReleaseVersion,
		ApprovalID:       req.ApprovalID,
		CallerSub:        req.CallerSub,
		WorkflowRef:      req.WorkflowRef,
		WorkflowSHA:      req.WorkflowSHA,
	})
	if err != nil || !res.Valid {
		t.Fatalf("Verify(envelope) failed: res=%+v err=%v", res, err)
	}

	// Tampering CommitSHA must fail verification.
	badRes, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:           "release-ed25519",
		Signature:        receipt.Signature,
		Mode:             ModeEnvelope,
		ArtifactSHA256:   req.ArtifactSHA256,
		RepoID:           req.RepoID,
		CommitSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ProvenanceDigest: req.ProvenanceDigest,
		ReleaseVersion:   req.ReleaseVersion,
		ApprovalID:       req.ApprovalID,
		CallerSub:        req.CallerSub,
		WorkflowRef:      req.WorkflowRef,
		WorkflowSHA:      req.WorkflowSHA,
	})
	if err != nil || badRes.Valid {
		t.Fatalf("expected tampered CommitSHA to fail verification: res=%+v err=%v", badRes, err)
	}

	// 2. Digest mode.
	req.Mode = ModeDigest
	dReceipt, err := svc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign(digest): %v", err)
	}
	dRes, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:         "release-ed25519",
		Signature:      dReceipt.Signature,
		Mode:           ModeDigest,
		ArtifactSHA256: req.ArtifactSHA256,
	})
	if err != nil || !dRes.Valid {
		t.Fatalf("Verify(digest) failed: res=%+v err=%v", dRes, err)
	}
}

func TestTauriMinisignPrehashedAndDigestRoundtrip(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()

	info, err := backend.GenerateKey(ctx, KeySpec{
		KeyID:     "desktop-updater",
		Algorithm: AlgEd25519Minisign,
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if info.MinisignKeyID == "" || info.MinisignPublicKey == "" {
		t.Fatalf("expected minisign public key metadata: %+v", info)
	}

	fixedTime := time.Date(2026, 12, 18, 19, 30, 0, 0, time.UTC)
	svc, err := NewService(backend, WithClock(func() time.Time { return fixedTime }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Simulate an actual Tauri release bundle (.tar.gz / .dmg / .AppImage).
	// CI computes SHA-256 + BLAKE2b-512 locally and sends ONLY digests to KMS.
	releaseBundle := bytes.Repeat([]byte("hanzo-desktop-tauri-release-archive-"), 4096)
	req := validSignRequest("desktop-updater", releaseBundle)
	req.ArtifactBLAKE2b512 = blake2b512Hex(releaseBundle)

	receipt, err := svc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign(minisign ED): %v", err)
	}

	// Verify that receipt.Signature is valid base64 of a 4-line minisign signature
	// with "ED" algorithm header (Tauri updater .sig format).
	rawSigBytes, err := base64.StdEncoding.DecodeString(receipt.Signature)
	if err != nil {
		t.Fatalf("receipt signature not base64: %v", err)
	}
	lines := splitNonEmptyLines(string(rawSigBytes))
	if len(lines) != 4 {
		t.Fatalf("expected 4 minisign lines, got %d: %q", len(lines), string(rawSigBytes))
	}
	sigBin, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(sigBin) != minisignSigBytes || sigBin[0] != 'E' || sigBin[1] != 'D' {
		t.Fatalf("expected prehashed ED minisign header, got %q", string(sigBin[:2]))
	}
	if !strings.Contains(lines[2], "sha256:"+req.ArtifactSHA256) || !strings.Contains(lines[2], "commit:"+req.CommitSHA) {
		t.Fatalf("trusted comment missing bindings: %q", lines[2])
	}

	// 1. Offline verification by a Tauri Desktop client holding ONLY the raw
	// releaseBundle bytes + tauri.conf.json pubkey (NO BLAKE2b digest pre-passed,
	// NO KMS connection, ZERO private key access).
	tc, ok, err := VerifyMinisignSignature(info.PublicKey, receipt.Signature, releaseBundle, nil, nil)
	if err != nil || !ok {
		t.Fatalf("Tauri client offline verification failed: ok=%v err=%v", ok, err)
	}
	if tc != receipt.TrustedComment {
		t.Fatalf("trusted comment mismatch: got %q want %q", tc, receipt.TrustedComment)
	}

	// 2. Also verify via Service.Verify with BLAKE2b digest only (no bundle bytes).
	vRes, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:             "desktop-updater",
		Signature:          receipt.Signature,
		ArtifactSHA256:     req.ArtifactSHA256,
		ArtifactBLAKE2b512: req.ArtifactBLAKE2b512,
	})
	if err != nil || !vRes.Valid {
		t.Fatalf("Service.Verify(minisign ED) failed: res=%+v err=%v", vRes, err)
	}

	// 3. Tampered release bundle MUST fail verification.
	tampered := append([]byte(nil), releaseBundle...)
	tampered[1234] ^= 0xff
	if _, ok, err := VerifyMinisignSignature(info.PublicKey, receipt.Signature, tampered, nil, nil); err != nil || ok {
		t.Fatalf("expected tampered bundle to fail minisign verify: ok=%v err=%v", ok, err)
	}

	// 4. Tampered trusted comment MUST fail global signature verification.
	tamperedLines := append([]string(nil), lines...)
	tamperedLines[2] = tamperedLines[2] + "\tevil:1"
	tamperedSig := base64.StdEncoding.EncodeToString([]byte(strings.Join(tamperedLines, "\n") + "\n"))
	if _, ok, err := VerifyMinisignSignature(info.PublicKey, tamperedSig, releaseBundle, nil, nil); err != nil || ok {
		t.Fatalf("expected tampered trusted comment to fail global signature: ok=%v err=%v", ok, err)
	}

	// 5. Digest-bound "Ed" mode (no ArtifactBLAKE2b512 supplied).
	reqDigestOnly := validSignRequest("desktop-updater", releaseBundle)
	digestReceipt, err := svc.Sign(ctx, reqDigestOnly)
	if err != nil {
		t.Fatalf("Sign(minisign Ed): %v", err)
	}
	vDigestRes, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:         "desktop-updater",
		Signature:      digestReceipt.Signature,
		ArtifactSHA256: reqDigestOnly.ArtifactSHA256,
	})
	if err != nil || !vDigestRes.Valid {
		t.Fatalf("Service.Verify(minisign Ed) failed: res=%+v err=%v", vDigestRes, err)
	}
}

func TestECDSAP256AndP384CosignCompatibleRoundtrip(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()
	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	artifact := []byte("oci-image-manifest-digest-payload")

	for _, tc := range []struct {
		keyID string
		alg   Algorithm
	}{
		{"cosign-p256", AlgECDSAP256},
		{"cosign-p384", AlgECDSAP384},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			info, err := backend.GenerateKey(ctx, KeySpec{KeyID: tc.keyID, Algorithm: tc.alg})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			// Envelope mode roundtrip.
			req := validSignRequest(tc.keyID, artifact)
			envReceipt, err := svc.Sign(ctx, req)
			if err != nil {
				t.Fatalf("Sign(envelope): %v", err)
			}
			res, err := svc.Verify(ctx, VerifyRequest{
				KeyRef:           tc.keyID,
				Signature:        envReceipt.Signature,
				Mode:             ModeEnvelope,
				ArtifactSHA256:   req.ArtifactSHA256,
				RepoID:           req.RepoID,
				CommitSHA:        req.CommitSHA,
				ProvenanceDigest: req.ProvenanceDigest,
				ReleaseVersion:   req.ReleaseVersion,
				ApprovalID:       req.ApprovalID,
				CallerSub:        req.CallerSub,
				WorkflowRef:      req.WorkflowRef,
				WorkflowSHA:      req.WorkflowSHA,
			})
			if err != nil || !res.Valid {
				t.Fatalf("Verify(envelope) failed: res=%+v err=%v", res, err)
			}

			// Cosign-compatible digest mode roundtrip + independent stdlib x509/ecdsa verification.
			req.Mode = ModeDigest
			if tc.alg == AlgECDSAP384 {
				req.ArtifactSHA384 = sha384Hex(artifact)
			}
			digReceipt, err := svc.Sign(ctx, req)
			if err != nil {
				t.Fatalf("Sign(digest): %v", err)
			}
			dRes, err := svc.Verify(ctx, VerifyRequest{
				KeyRef:         tc.keyID,
				Signature:      digReceipt.Signature,
				Mode:           ModeDigest,
				ArtifactSHA256: req.ArtifactSHA256,
				ArtifactSHA384: req.ArtifactSHA384,
			})
			if err != nil || !dRes.Valid {
				t.Fatalf("Verify(digest) failed: res=%+v err=%v", dRes, err)
			}

			// Cross-verify using Go stdlib x509 + ecdsa.VerifyASN1 (zero signer package help).
			block, _ := pem.Decode([]byte(info.PublicKey))
			if block == nil {
				t.Fatalf("expected PEM public key")
			}
			pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Fatalf("x509.ParsePKIXPublicKey: %v", err)
			}
			pub := pubAny.(*ecdsa.PublicKey)
			rawSig, err := base64.StdEncoding.DecodeString(digReceipt.Signature)
			if err != nil {
				t.Fatalf("decode signature: %v", err)
			}
			var digest []byte
			if tc.alg == AlgECDSAP256 {
				s := sha256.Sum256(artifact)
				digest = s[:]
			} else {
				s := sha512.Sum384(artifact)
				digest = s[:]
			}
			if !ecdsa.VerifyASN1(pub, digest, rawSig) {
				t.Fatalf("stdlib ecdsa.VerifyASN1 rejected %s Cosign digest signature", tc.alg)
			}
		})
	}
}

func TestMLDSA65PostQuantumRoundtrip(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()
	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if _, err := backend.GenerateKey(ctx, KeySpec{KeyID: "pq-release", Algorithm: AlgMLDSA65}); err != nil {
		t.Fatalf("GenerateKey(ml-dsa-65): %v", err)
	}

	artifact := []byte("quantum-safe-artifact-payload")
	req := validSignRequest("pq-release", artifact)

	receipt, err := svc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign(ml-dsa-65 envelope): %v", err)
	}
	res, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:           "pq-release",
		Signature:        receipt.Signature,
		Mode:             ModeEnvelope,
		ArtifactSHA256:   req.ArtifactSHA256,
		RepoID:           req.RepoID,
		CommitSHA:        req.CommitSHA,
		ProvenanceDigest: req.ProvenanceDigest,
		ReleaseVersion:   req.ReleaseVersion,
		ApprovalID:       req.ApprovalID,
		CallerSub:        req.CallerSub,
		WorkflowRef:      req.WorkflowRef,
		WorkflowSHA:      req.WorkflowSHA,
	})
	if err != nil || !res.Valid {
		t.Fatalf("Verify(ml-dsa-65 envelope) failed: res=%+v err=%v", res, err)
	}

	// Digest mode roundtrip.
	req.Mode = ModeDigest
	dReceipt, err := svc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign(ml-dsa-65 digest): %v", err)
	}
	dRes, err := svc.Verify(ctx, VerifyRequest{
		KeyRef:         "pq-release",
		Signature:      dReceipt.Signature,
		Mode:           ModeDigest,
		ArtifactSHA256: req.ArtifactSHA256,
	})
	if err != nil || !dRes.Valid {
		t.Fatalf("Verify(ml-dsa-65 digest) failed: res=%+v err=%v", dRes, err)
	}
}

func TestStrictBindingAndPolicyRejections(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()

	_, err = backend.GenerateKey(ctx, KeySpec{
		KeyID:     "strict-release-key",
		Algorithm: AlgEd25519,
		Policy: KeyPolicy{
			AllowedRepos:     []string{"hanzoai/desktop"},
			AllowedCallers:   []string{"repo:hanzoai/desktop:ref:refs/tags/v2.4.1"},
			AllowedWorkflows: []string{"hanzoai/desktop/.github/workflows/release.yml"},
			RequireApproval:  true,
		},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	artifact := []byte("artifact")
	cases := []struct {
		name    string
		mutate  func(*SignRequest)
		wantErr error
	}{
		{
			name:    "missing artifact_sha256",
			mutate:  func(r *SignRequest) { r.ArtifactSHA256 = "" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "non-hex artifact_sha256",
			mutate:  func(r *SignRequest) { r.ArtifactSHA256 = "not-a-valid-sha256" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "mutable branch commit_sha",
			mutate:  func(r *SignRequest) { r.CommitSHA = "main" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "mutable tag commit_sha",
			mutate:  func(r *SignRequest) { r.CommitSHA = "v2.4.1" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "short commit_sha",
			mutate:  func(r *SignRequest) { r.CommitSHA = "01234567" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "missing provenance_digest",
			mutate:  func(r *SignRequest) { r.ProvenanceDigest = "" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "missing caller_sub",
			mutate:  func(r *SignRequest) { r.CallerSub = "" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "unauthorized repo_id",
			mutate:  func(r *SignRequest) { r.RepoID = "attacker/evil-fork" },
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "unauthorized caller_sub",
			mutate:  func(r *SignRequest) { r.CallerSub = "repo:hanzoai/desktop:ref:refs/heads/pr-123" },
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "unauthorized workflow_ref",
			mutate:  func(r *SignRequest) { r.WorkflowRef = "hanzoai/desktop/.github/workflows/ci.yml" },
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "missing workflow_sha with workflow allowlist",
			mutate:  func(r *SignRequest) { r.WorkflowSHA = "" },
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "mutable workflow_sha",
			mutate:  func(r *SignRequest) { r.WorkflowSHA = "main" },
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "missing required approval_id",
			mutate:  func(r *SignRequest) { r.ApprovalID = "" },
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "algorithm mismatch",
			mutate:  func(r *SignRequest) { r.Algorithm = AlgECDSAP256 },
			wantErr: ErrAlgorithmMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validSignRequest("strict-release-key", artifact)
			tc.mutate(&req)
			receipt, err := svc.Sign(ctx, req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v (receipt=%+v), want %v", err, receipt, tc.wantErr)
			}
			if receipt != nil {
				t.Fatalf("must not emit receipt on rejected request")
			}
		})
	}

	// Failing audit hook MUST fail closed and suppress the signature.
	auditFailSvc, _ := NewService(backend, WithAuditHook(func(context.Context, *SignReceipt) error {
		return errors.New("audit trail offline")
	}))
	if receipt, err := auditFailSvc.Sign(ctx, validSignRequest("strict-release-key", artifact)); err == nil || receipt != nil {
		t.Fatalf("expected audit failure to fail closed, got receipt=%+v err=%v", receipt, err)
	}

	// Disabled key MUST refuse signing.
	if err := backend.DisableKey(ctx, "strict-release-key"); err != nil {
		t.Fatalf("DisableKey: %v", err)
	}
	if _, err := svc.Sign(ctx, validSignRequest("strict-release-key", artifact)); !errors.Is(err, ErrKeyDisabled) {
		t.Fatalf("expected ErrKeyDisabled, got %v", err)
	}
}

type memPersist struct {
	mu    sync.RWMutex
	blobs map[string][]byte
}

func (m *memPersist) PutSealedKey(_ context.Context, keyID string, blob []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blobs == nil {
		m.blobs = map[string][]byte{}
	}
	m.blobs[keyID] = append([]byte(nil), blob...)
	return nil
}

func (m *memPersist) GetSealedKey(_ context.Context, keyID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.blobs[keyID]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return append([]byte(nil), b...), nil
}

func TestNonExportableEnforcementAndCloseZeroize(t *testing.T) {
	ctx := context.Background()
	mk := testMasterKey(t)
	persist := &memPersist{}
	backend, err := NewSealedBackend(mk, persist)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}

	if _, err := backend.GenerateKey(ctx, KeySpec{KeyID: "custody-key", Algorithm: AlgEd25519}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// ExportKey MUST unconditionally fail with ErrKeyNonExportable.
	if err := svc.ExportKey(ctx, "custody-key"); !errors.Is(err, ErrKeyNonExportable) {
		t.Fatalf("ExportKey got %v, want ErrKeyNonExportable", err)
	}

	// IsNonExportablePath must flag signing-keys subtree regardless of slashes.
	for _, p := range []string{"signing-keys", "/signing-keys", "/signing-keys/release", "signing-keys/desktop/prod"} {
		if !IsNonExportablePath(p) {
			t.Fatalf("expected IsNonExportablePath(%q) = true", p)
		}
	}
	for _, p := range []string{"", "/", "/ci", "/ci/signing-keys", "/signing-keys-other"} {
		if IsNonExportablePath(p) {
			t.Fatalf("expected IsNonExportablePath(%q) = false", p)
		}
	}

	// Verify persisted sealed blob can be reloaded by a fresh backend with the
	// same master key, and FAILS to unseal with a wrong master key.
	reloaded, err := NewSealedBackend(mk, persist)
	if err != nil {
		t.Fatalf("reloaded backend: %v", err)
	}
	defer reloaded.Close()
	reloadedSvc, _ := NewService(reloaded)
	req := validSignRequest("custody-key", []byte("reloaded-artifact"))
	receipt, err := reloadedSvc.Sign(ctx, req)
	if err != nil {
		t.Fatalf("Sign after reload: %v", err)
	}
	vRes, err := reloadedSvc.Verify(ctx, VerifyRequest{
		KeyRef:           "custody-key",
		Signature:        receipt.Signature,
		Mode:             ModeEnvelope,
		ArtifactSHA256:   req.ArtifactSHA256,
		RepoID:           req.RepoID,
		CommitSHA:        req.CommitSHA,
		ProvenanceDigest: req.ProvenanceDigest,
		ReleaseVersion:   req.ReleaseVersion,
		ApprovalID:       req.ApprovalID,
		CallerSub:        req.CallerSub,
		WorkflowRef:      req.WorkflowRef,
		WorkflowSHA:      req.WorkflowSHA,
	})
	if err != nil || !vRes.Valid {
		t.Fatalf("Verify after reload failed: res=%+v err=%v", vRes, err)
	}

	wrongBackend, _ := NewSealedBackend(testMasterKey(t), persist)
	defer wrongBackend.Close()
	wrongSvc, _ := NewService(wrongBackend)
	if _, err := wrongSvc.Sign(ctx, req); err == nil {
		t.Fatalf("expected wrong master key to fail unsealing")
	}

	// Close must zeroize master key and refuse subsequent signing.
	if err := backend.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, b := range backend.masterKey {
		if b != 0 {
			t.Fatalf("masterKey byte %d was not zeroized on Close", i)
		}
	}
	if _, err := svc.Sign(ctx, req); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}
}

func TestConcurrentRaceSigningAllAlgorithms(t *testing.T) {
	ctx := context.Background()
	backend, err := NewSealedBackend(testMasterKey(t), nil)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()
	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	algs := []Algorithm{
		AlgEd25519,
		AlgEd25519Minisign,
		AlgECDSAP256,
		AlgECDSAP384,
		AlgMLDSA65,
	}
	for _, alg := range algs {
		if _, err := backend.GenerateKey(ctx, KeySpec{KeyID: "conc-" + string(alg), Algorithm: alg}); err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(algs)*8)
	for _, alg := range algs {
		for i := range 8 {
			wg.Add(1)
			go func(a Algorithm, idx int) {
				defer wg.Done()
				keyRef := "conc-" + string(a)
				payload := []byte(fmt.Sprintf("concurrent-%s-%d", a, idx))
				req := validSignRequest(keyRef, payload)
				if a == AlgEd25519Minisign {
					req.ArtifactBLAKE2b512 = blake2b512Hex(payload)
				}
				receipt, err := svc.Sign(ctx, req)
				if err != nil {
					errCh <- fmt.Errorf("%s[%d] sign: %w", a, idx, err)
					return
				}
				vRes, err := svc.Verify(ctx, VerifyRequest{
					KeyRef:             keyRef,
					Signature:          receipt.Signature,
					Mode:               receipt.Mode,
					ArtifactSHA256:     req.ArtifactSHA256,
					ArtifactBLAKE2b512: req.ArtifactBLAKE2b512,
					RepoID:             req.RepoID,
					CommitSHA:          req.CommitSHA,
					ProvenanceDigest:   req.ProvenanceDigest,
					ReleaseVersion:     req.ReleaseVersion,
					ApprovalID:         req.ApprovalID,
					CallerSub:          req.CallerSub,
					WorkflowRef:        req.WorkflowRef,
					WorkflowSHA:        req.WorkflowSHA,
				})
				if err != nil || !vRes.Valid {
					errCh <- fmt.Errorf("%s[%d] verify: valid=%v err=%v", a, idx, vRes != nil && vRes.Valid, err)
				}
			}(alg, i)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// mockHSMBackend proves that any external HSM / MPC / CryptoTokenKit backend
// implementing SignerBackend can produce valid Tauri minisign signatures
// without ever exposing private key material to Service.
type mockHSMBackend struct {
	info  KeyInfo
	priv  ed25519.PrivateKey
	calls atomic.Int32
}

func (m *mockHSMBackend) SignRaw(_ context.Context, keyID string, _ uint32, _ Algorithm, message []byte, _ []byte, _ bool) ([]byte, error) {
	if keyID != m.info.KeyID {
		return nil, ErrKeyNotFound
	}
	m.calls.Add(1)
	return ed25519.Sign(m.priv, message), nil
}

func (m *mockHSMBackend) PublicKey(_ context.Context, keyID string) (*KeyInfo, error) {
	if keyID != m.info.KeyID {
		return nil, ErrKeyNotFound
	}
	cp := m.info
	return &cp, nil
}

func (m *mockHSMBackend) ImportKey(_ context.Context, _ ImportKeyRequest) (*KeyMetadata, error) {
	return nil, ErrKeyNonExportable
}

func (m *mockHSMBackend) Close() error { return nil }

func TestPluggableHSMBackendTauriMinisign(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	msID := MinisignKeyID(pub)
	rawPub, tauriPub := FormatMinisignPublicKey(msID, pub)
	hsm := &mockHSMBackend{
		info: KeyInfo{
			KeyID:             "hsm-tauri-key",
			KeyVersion:        1,
			Algorithm:         AlgEd25519Minisign,
			PublicKey:         tauriPub,
			MinisignKeyID:     MinisignKeyIDHex(msID),
			MinisignPublicKey: rawPub,
			NonExportable:     true,
		},
		priv: priv,
	}

	svc, err := NewService(hsm)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	bundle := []byte("signed-by-remote-hsm-without-key-export")
	req := validSignRequest("hsm-tauri-key", bundle)
	req.ArtifactBLAKE2b512 = blake2b512Hex(bundle)

	receipt, err := svc.Sign(context.Background(), req)
	if err != nil {
		t.Fatalf("Sign via HSM backend: %v", err)
	}
	if hsm.calls.Load() != 2 {
		t.Fatalf("expected 2 HSM SignRaw calls (primary + global minisign sig), got %d", hsm.calls.Load())
	}
	if _, ok, err := VerifyMinisignSignature(tauriPub, receipt.Signature, bundle, nil, nil); err != nil || !ok {
		t.Fatalf("offline Tauri verification of HSM minisign failed: ok=%v err=%v", ok, err)
	}
}
