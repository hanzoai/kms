// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package signer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"lux.network/crypto/mldsa"
)

func assertAllZero(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s was not zeroized at byte %d (got 0x%02x)", label, i, v)
		}
	}
}

func TestImportKeyAllAlgorithmsAndZeroization(t *testing.T) {
	ctx := context.Background()
	store := &memPersist{}
	var backend *StoreBackend
	backend, err := NewSealedBackend(testMasterKey(t), store)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()
	svc, err := NewService(backend)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	artifact := []byte("hanzo-phase2-imported-custody-artifact")

	t.Run("ed25519-raw-seed", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		seedBuf := append([]byte(nil), priv.Seed()...)
		seedCopy := append([]byte(nil), seedBuf...)

		meta, err := svc.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-ed25519-seed",
			Algorithm:  AlgEd25519,
			PrivateKey: seedBuf,
			Policy:     KeyPolicy{AllowedCallers: []string{"ci-signer"}},
		})
		if err != nil {
			t.Fatalf("ImportKey: %v", err)
		}
		assertAllZero(t, "seedBuf", seedBuf)
		if meta.KeyID != "imp-ed25519-seed" || meta.KeyVersion != 1 || meta.Algorithm != AlgEd25519 {
			t.Fatalf("unexpected metadata: %+v", meta)
		}
		if meta.PublicKey != base64.StdEncoding.EncodeToString(pub) {
			t.Fatalf("public key mismatch: got %q", meta.PublicKey)
		}
		if len(meta.Fingerprint) != 64 {
			t.Fatalf("expected 64-hex fingerprint, got %q", meta.Fingerprint)
		}
		if !meta.NonExportable {
			t.Fatal("imported key must be non-exportable")
		}
		if len(meta.Policy.AllowedCallers) != 1 || meta.Policy.AllowedCallers[0] != "ci-signer" {
			t.Fatalf("policy allowed_callers lost: %+v", meta.Policy)
		}

		// Metadata JSON and persisted sealed blob must NEVER contain private seed bytes.
		metaJSON, _ := json.Marshal(meta)
		if bytes.Contains(metaJSON, seedCopy) || bytes.Contains(metaJSON, []byte(base64.StdEncoding.EncodeToString(seedCopy))) {
			t.Fatal("KeyMetadata JSON leaked private seed")
		}
		if blob := store.blobs["imp-ed25519-seed"]; bytes.Contains(blob, seedCopy) {
			t.Fatal("persisted sealed blob contains plaintext private seed")
		}

		// Sign and verify with the imported key.
		req := validSignRequest("imp-ed25519-seed", artifact)
		req.CallerSub = "ci-signer"
		receipt, err := svc.Sign(ctx, req)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		res, err := svc.Verify(ctx, VerifyRequest{
			KeyRef:           "imp-ed25519-seed",
			Signature:        receipt.Signature,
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
			t.Fatalf("Verify failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("ed25519-minisign-encrypted-tauri-key", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		// Use an arbitrary pre-existing minisign keynum (like an already-shipped Tauri key).
		origKeyID := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		origPubText, origTauriPub := FormatMinisignPublicKey(origKeyID, pub)
		passphrase := []byte("super-secret-migration-passphrase")
		_, tauriPrivB64, err := FormatMinisignPrivateKey(origKeyID, priv, passphrase)
		if err != nil {
			t.Fatalf("FormatMinisignPrivateKey: %v", err)
		}

		// Wrong passphrase must fail closed with ErrInvalidPassphrase and still zeroize buffers.
		badPrivBuf := []byte(tauriPrivB64)
		badPassBuf := []byte("wrong-passphrase")
		if _, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "desktop-tauri-updater",
			Algorithm:  "tauri-minisign",
			PrivateKey: badPrivBuf,
			Passphrase: badPassBuf,
		}); !errors.Is(err, ErrInvalidPassphrase) {
			t.Fatalf("wrong passphrase err = %v, want ErrInvalidPassphrase", err)
		}
		assertAllZero(t, "badPrivBuf", badPrivBuf)
		assertAllZero(t, "badPassBuf", badPassBuf)

		// Correct passphrase decrypts in-memory, preserves exact 8-byte keynum, seals under KMS, zeroizes inputs.
		privBuf := []byte(tauriPrivB64)
		passBuf := append([]byte(nil), passphrase...)
		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "desktop-tauri-updater",
			Algorithm:  "tauri-minisign",
			PrivateKey: privBuf,
			Passphrase: passBuf,
			Policy: KeyPolicy{
				AllowedRepos:   []string{"hanzoai/desktop"},
				AllowedCallers: []string{"github-oidc:hanzoai/desktop"},
			},
		})
		if err != nil {
			t.Fatalf("ImportKey encrypted minisign: %v", err)
		}
		assertAllZero(t, "privBuf", privBuf)
		assertAllZero(t, "passBuf", passBuf)

		if meta.Algorithm != AlgEd25519Minisign {
			t.Fatalf("algorithm = %q, want %q", meta.Algorithm, AlgEd25519Minisign)
		}
		if meta.PublicKey != origTauriPub {
			t.Fatalf("imported Tauri pubkey mismatch:\ngot:  %s\nwant: %s", meta.PublicKey, origTauriPub)
		}
		if meta.MinisignPublicKey != origPubText {
			t.Fatalf("imported minisign pubkey text mismatch")
		}
		if meta.MinisignKeyID != MinisignKeyIDHex(origKeyID) {
			t.Fatalf("minisign key id = %q, want %q", meta.MinisignKeyID, MinisignKeyIDHex(origKeyID))
		}
		if len(meta.Fingerprint) != 64 {
			t.Fatalf("expected 64-hex fingerprint, got %q", meta.Fingerprint)
		}

		// Sign an update bundle and verify offline against the ORIGINAL shipped Tauri pubkey.
		req := validSignRequest("desktop-tauri-updater", artifact)
		req.RepoID = "hanzoai/desktop"
		req.CallerSub = "github-oidc:hanzoai/desktop"
		req.ArtifactBLAKE2b512 = blake2b512Hex(artifact)
		receipt, err := svc.Sign(ctx, req)
		if err != nil {
			t.Fatalf("Sign imported minisign: %v", err)
		}
		tc, ok, err := VerifyMinisignSignature(origTauriPub, receipt.Signature, artifact, nil, nil)
		if err != nil || !ok {
			t.Fatalf("offline verification against original Tauri pubkey failed: ok=%v err=%v", ok, err)
		}
		if tc == "" {
			t.Fatal("expected non-empty trusted comment")
		}
	})

	t.Run("ed25519-minisign-unencrypted-2line", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		origKeyID := [8]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02}
		_, origTauriPub := FormatMinisignPublicKey(origKeyID, pub)
		rawText, _, err := FormatMinisignPrivateKey(origKeyID, priv, nil)
		if err != nil {
			t.Fatalf("FormatMinisignPrivateKey unencrypted: %v", err)
		}
		privBuf := []byte(rawText)
		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-minisign-unenc",
			Algorithm:  AlgEd25519Minisign,
			PrivateKey: privBuf,
		})
		if err != nil {
			t.Fatalf("ImportKey unencrypted minisign: %v", err)
		}
		assertAllZero(t, "privBuf", privBuf)
		if meta.PublicKey != origTauriPub {
			t.Fatalf("unencrypted minisign pubkey mismatch")
		}
	})

	t.Run("ed25519-minisign-raw-seed-with-keyid", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		wantID := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
		_, wantPub := FormatMinisignPublicKey(wantID, pub)
		seedBuf := append([]byte(nil), priv.Seed()...)
		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:         "imp-minisign-seed",
			Algorithm:     AlgEd25519Minisign,
			PrivateKey:    seedBuf,
			MinisignKeyID: MinisignKeyIDHex(wantID),
		})
		if err != nil {
			t.Fatalf("ImportKey minisign seed: %v", err)
		}
		assertAllZero(t, "seedBuf", seedBuf)
		if meta.PublicKey != wantPub {
			t.Fatalf("minisign seed pubkey mismatch")
		}
	})

	t.Run("ecdsa-p256-pem-and-scalar", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey P256: %v", err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalPKCS8: %v", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

		// Curve mismatch (P-256 key imported as P-384) must fail with ErrAlgorithmMismatch.
		wrongCurveBuf := append([]byte(nil), pemBytes...)
		if _, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-wrong-curve",
			Algorithm:  AlgECDSAP384,
			PrivateKey: wrongCurveBuf,
		}); !errors.Is(err, ErrAlgorithmMismatch) {
			t.Fatalf("curve mismatch err = %v, want ErrAlgorithmMismatch", err)
		}
		assertAllZero(t, "wrongCurveBuf", wrongCurveBuf)

		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-ecdsa-p256",
			Algorithm:  AlgECDSAP256,
			PrivateKey: pemBytes,
		})
		if err != nil {
			t.Fatalf("ImportKey P256: %v", err)
		}
		assertAllZero(t, "pemBytes", pemBytes)
		if meta.Algorithm != AlgECDSAP256 || len(meta.Fingerprint) != 64 {
			t.Fatalf("unexpected P256 metadata: %+v", meta)
		}

		req := validSignRequest("imp-ecdsa-p256", artifact)
		req.Mode = ModeDigest
		receipt, err := svc.Sign(ctx, req)
		if err != nil {
			t.Fatalf("Sign P256: %v", err)
		}
		res, err := svc.Verify(ctx, VerifyRequest{
			KeyRef:         "imp-ecdsa-p256",
			Signature:      receipt.Signature,
			Mode:           ModeDigest,
			ArtifactSHA256: req.ArtifactSHA256,
		})
		if err != nil || !res.Valid {
			t.Fatalf("Verify P256 failed: res=%+v err=%v", res, err)
		}

		// Also import raw 32-byte scalar.
		scalar := make([]byte, 32)
		priv.D.FillBytes(scalar)
		meta2, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-ecdsa-p256-scalar",
			Algorithm:  AlgECDSAP256,
			PrivateKey: scalar,
		})
		if err != nil {
			t.Fatalf("ImportKey P256 scalar: %v", err)
		}
		assertAllZero(t, "scalar", scalar)
		if meta2.PublicKey != meta.PublicKey || meta2.Fingerprint != meta.Fingerprint {
			t.Fatalf("scalar import public key / fingerprint differed from PEM import")
		}
	})

	t.Run("ecdsa-p384-sec1-pem", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey P384: %v", err)
		}
		sec1, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalECPrivateKey: %v", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-ecdsa-p384",
			Algorithm:  AlgECDSAP384,
			PrivateKey: pemBytes,
		})
		if err != nil {
			t.Fatalf("ImportKey P384: %v", err)
		}
		assertAllZero(t, "pemBytes", pemBytes)
		if meta.Algorithm != AlgECDSAP384 || len(meta.Fingerprint) != 64 {
			t.Fatalf("unexpected P384 metadata: %+v", meta)
		}

		req := validSignRequest("imp-ecdsa-p384", artifact)
		receipt, err := svc.Sign(ctx, req)
		if err != nil {
			t.Fatalf("Sign P384: %v", err)
		}
		res, err := svc.Verify(ctx, VerifyRequest{
			KeyRef:           "imp-ecdsa-p384",
			Signature:        receipt.Signature,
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
			t.Fatalf("Verify P384 failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("ml-dsa-65-base64", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		if err != nil {
			t.Fatalf("mldsa.GenerateKey: %v", err)
		}
		defer priv.Zeroize()
		wantPub := base64.StdEncoding.EncodeToString(priv.PublicKey.Bytes())
		rawBytes := priv.Bytes()
		b64Buf := []byte(base64.StdEncoding.EncodeToString(rawBytes))
		zeroBytes(rawBytes)

		meta, err := backend.ImportKey(ctx, ImportKeyRequest{
			KeyID:      "imp-mldsa65",
			Algorithm:  AlgMLDSA65,
			PrivateKey: b64Buf,
		})
		if err != nil {
			t.Fatalf("ImportKey ML-DSA-65: %v", err)
		}
		assertAllZero(t, "b64Buf", b64Buf)
		if meta.PublicKey != wantPub || len(meta.Fingerprint) != 64 {
			t.Fatalf("ML-DSA-65 pubkey/fingerprint mismatch: %+v", meta)
		}

		req := validSignRequest("imp-mldsa65", artifact)
		receipt, err := svc.Sign(ctx, req)
		if err != nil {
			t.Fatalf("Sign ML-DSA-65: %v", err)
		}
		res, err := svc.Verify(ctx, VerifyRequest{
			KeyRef:           "imp-mldsa65",
			Signature:        receipt.Signature,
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
			t.Fatalf("Verify ML-DSA-65 failed: res=%+v err=%v", res, err)
		}
	})
}

func TestImportKeyOverwriteRefusedAndRotateIncrementsVersion(t *testing.T) {
	ctx := context.Background()
	store := &memPersist{}
	mk := testMasterKey(t)
	backend, err := NewSealedBackend(mk, store)
	if err != nil {
		t.Fatalf("NewSealedBackend: %v", err)
	}
	defer backend.Close()

	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)

	meta1, err := backend.ImportKey(ctx, ImportKeyRequest{
		KeyID:      "rotate-target",
		Algorithm:  AlgEd25519,
		PrivateKey: append([]byte(nil), priv1.Seed()...),
	})
	if err != nil || meta1.KeyVersion != 1 {
		t.Fatalf("initial import: meta=%+v err=%v", meta1, err)
	}

	// Overwrite without Rotate=true MUST fail with ErrKeyExists.
	dupBuf := append([]byte(nil), priv2.Seed()...)
	if _, err := backend.ImportKey(ctx, ImportKeyRequest{
		KeyID:      "rotate-target",
		Algorithm:  AlgEd25519,
		PrivateKey: dupBuf,
	}); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("overwrite without Rotate err = %v, want ErrKeyExists", err)
	}
	assertAllZero(t, "dupBuf", dupBuf)

	// Rotate with mismatched algorithm MUST fail with ErrAlgorithmMismatch.
	mismatchBuf := append([]byte(nil), priv2.Seed()...)
	if _, err := backend.ImportKey(ctx, ImportKeyRequest{
		KeyID:      "rotate-target",
		Algorithm:  AlgEd25519Minisign,
		PrivateKey: mismatchBuf,
		Rotate:     true,
	}); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("rotate algorithm mismatch err = %v, want ErrAlgorithmMismatch", err)
	}
	assertAllZero(t, "mismatchBuf", mismatchBuf)

	// Rotate with Rotate=true and matching algorithm increments KeyVersion to 2.
	rotBuf := append([]byte(nil), priv2.Seed()...)
	meta2, err := backend.ImportKey(ctx, ImportKeyRequest{
		KeyID:      "rotate-target",
		Algorithm:  AlgEd25519,
		PrivateKey: rotBuf,
		Rotate:     true,
	})
	if err != nil {
		t.Fatalf("rotate import failed: %v", err)
	}
	assertAllZero(t, "rotBuf", rotBuf)
	if meta2.KeyVersion != 2 {
		t.Fatalf("rotated version = %d, want 2", meta2.KeyVersion)
	}
	if meta2.PublicKey == meta1.PublicKey || meta2.Fingerprint == meta1.Fingerprint {
		t.Fatal("rotated key should have new public key and fingerprint")
	}

	// Reload from persistence into a fresh SealedBackend and verify version 2 persists.
	backend2, err := NewSealedBackend(mk, store)
	if err != nil {
		t.Fatalf("NewSealedBackend reload: %v", err)
	}
	defer backend2.Close()
	pub, err := backend2.PublicKey(ctx, "rotate-target")
	if err != nil || pub.KeyVersion != 2 || pub.Fingerprint != meta2.Fingerprint {
		t.Fatalf("reloaded key = %+v err=%v, want version 2", pub, err)
	}
}
