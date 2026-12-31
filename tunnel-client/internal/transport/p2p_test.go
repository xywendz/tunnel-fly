package transport

import (
	"crypto/sha256"
	"testing"
)

func TestP2PCertificateFingerprint(t *testing.T) {
	cert1, fp1, err := GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	cert2, fp2, err := GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if len(fp1) != sha256.Size*2 || !ValidCertFingerprint(fp1) {
		t.Fatalf("invalid fingerprint: %q", fp1)
	}
	if fp1 == fp2 {
		t.Fatal("ephemeral certificates must have distinct fingerprints")
	}
	if got := CertFingerprint(cert1.Certificate[0]); got != fp1 {
		t.Fatalf("fingerprint mismatch: %s != %s", got, fp1)
	}
	if !ValidCertFingerprint(fp1) || ValidCertFingerprint("zz") || ValidCertFingerprint("") {
		t.Fatal("ValidCertFingerprint returned unexpected result")
	}

	verify := VerifyP2PFingerprint(fp1)
	if err := verify([][]byte{cert1.Certificate[0]}, nil); err != nil {
		t.Fatalf("expected matching fingerprint to pass: %v", err)
	}
	if err := verify([][]byte{cert2.Certificate[0]}, nil); err == nil {
		t.Fatal("expected mismatched certificate to be rejected")
	}
	if err := verify(nil, nil); err == nil {
		t.Fatal("expected empty certificate chain to be rejected")
	}
	bad := VerifyP2PFingerprint("not-hex")
	if err := bad([][]byte{cert1.Certificate[0]}, nil); err == nil {
		t.Fatal("expected invalid expected fingerprint to be rejected")
	}
}
