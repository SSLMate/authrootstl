package authrootstl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	der, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func utf16le(s string) []byte {
	var b []byte
	for _, unit := range utf16.Encode([]rune(s)) {
		b = append(b, byte(unit), byte(unit>>8))
	}
	return b
}

func expectError(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: unexpectedly succeeded", name)
	} else if !strings.Contains(err.Error(), want) {
		t.Errorf("%s: error is %q, which does not contain %q", name, err, want)
	}
}

func TestEmbeddedRoot(t *testing.T) {
	fingerprint := sha256.Sum256(microsoftRoot2010)
	if got := hex.EncodeToString(fingerprint[:]); got != "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e" {
		t.Errorf("embedded root has fingerprint %s", got)
	}
}

func TestVerifyValid(t *testing.T) {
	// These two files were signed under different intermediates
	for _, test := range []struct {
		file          string
		effectiveDate time.Time
	}{
		{"authroot-20250826.stl", date(2025, 8, 26)},
		{"authroot-20261107.stl", date(2026, 11, 7)},
	} {
		ctl, err := ParseAuthrootstl(readTestdata(t, test.file))
		if err != nil {
			t.Errorf("%s: %s", test.file, err)
			continue
		}
		if got := ctl.EffectiveDate.Truncate(24 * time.Hour); !got.Equal(test.effectiveDate) {
			t.Errorf("%s: effective date = %s, want %s", test.file, got, test.effectiveDate)
		}
		if len(ctl.Subjects) == 0 {
			t.Errorf("%s: no subjects", test.file)
		}
	}
}

func TestVerifyTampered(t *testing.T) {
	original := readTestdata(t, "authroot-20261107.stl")

	// Change a friendly name in the CTL
	oldName, newName := utf16le("GlobalSign Root CA - R6"), utf16le("GlobalSign Root CA - R7")
	if bytes.Count(original, oldName) != 1 {
		t.Fatal("friendly name not found exactly once in test data")
	}
	_, err := ParseAuthrootstl(bytes.Replace(original, oldName, newName, 1))
	expectError(t, "changed content", err, "message digest attribute does not match content")

	// Also change the message digest attribute to match the changed CTL
	data, err := parseSignedData(original)
	if err != nil {
		t.Fatal(err)
	}
	contentValue := data.content
	if !contentValue.ReadASN1(&contentValue, cryptobyte_asn1.SEQUENCE) {
		t.Fatal("malformed content")
	}
	oldDigest := sha256.Sum256(contentValue)
	if bytes.Count(original, oldDigest[:]) != 1 {
		t.Fatal("message digest not found exactly once in test data")
	}
	newDigest := sha256.Sum256(bytes.Replace(contentValue, oldName, newName, 1))
	tampered := bytes.Replace(original, oldName, newName, 1)
	tampered = bytes.Replace(tampered, oldDigest[:], newDigest[:], 1)
	_, err = ParseAuthrootstl(tampered)
	expectError(t, "changed content and digest", err, "invalid signature")

	// Change the signature, which is at the very end
	tampered = bytes.Clone(original)
	tampered[len(tampered)-1] ^= 1
	_, err = ParseAuthrootstl(tampered)
	expectError(t, "changed signature", err, "invalid signature")

	// Trailing garbage
	_, err = ParseAuthrootstl(append(bytes.Clone(original), 0))
	expectError(t, "trailing byte", err, "trailing bytes")
}

func TestVerifyUntrustedRoot(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Same name as the real root, different key
	realRoot, err := x509.ParseCertificate(microsoftRoot2010)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "placeholder"},
		RawSubject:            realRoot.RawSubject,
		NotBefore:             realRoot.NotBefore,
		NotAfter:              realRoot.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	fakeRoot, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(fakeRoot)

	_, err = parseAuthrootstl(readTestdata(t, "authroot-20261107.stl"), roots)
	expectError(t, "untrusted root", err, "error verifying signer")

	_, err = parseAuthrootstl(readTestdata(t, "authroot-20261107.stl"), x509.NewCertPool())
	expectError(t, "no roots", err, "error verifying signer")
}

func TestVerifySignerValidity(t *testing.T) {
	data, err := parseSignedData(readTestdata(t, "authroot-20261107.stl"))
	if err != nil {
		t.Fatal(err)
	}
	signers, err := data.verifySignature()
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 1 {
		t.Fatalf("%d signers, want 1", len(signers))
	}
	signer := signers[0]
	roots, err := microsoftRoots()
	if err != nil {
		t.Fatal(err)
	}
	if signer.Subject.CommonName != "Microsoft Certificate Trust List Publisher" {
		t.Errorf("signer is %q", signer.Subject)
	}
	if err := verifySigner(signer, data.certs, roots, date(2026, 11, 7)); err != nil {
		t.Errorf("at effective date: %s", err)
	}
	// The signer's certificate is valid from 2026-09-24 to 2027-09-22
	expectError(t, "before signer was valid", verifySigner(signer, data.certs, roots, date(2026, 9, 1)), "expired or is not yet valid")
	expectError(t, "after signer expired", verifySigner(signer, data.certs, roots, date(2027, 10, 1)), "expired or is not yet valid")
	// Without the intermediate, there's no chain
	expectError(t, "no intermediates", verifySigner(signer, nil, roots, date(2026, 11, 7)), "unknown authority")
}

func TestChainCanSignRootList(t *testing.T) {
	with := &x509.Certificate{UnknownExtKeyUsage: oidList(oidRootListSigner)}
	other := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	none := &x509.Certificate{}
	root := &x509.Certificate{}
	for _, test := range []struct {
		name  string
		chain []*x509.Certificate
		want  bool
	}{
		{"signer and CA have EKU", []*x509.Certificate{with, with, root}, true},
		{"CA has no EKUs", []*x509.Certificate{with, none, root}, true},
		{"signer directly under root", []*x509.Certificate{with, root}, true},
		{"signer has no EKUs", []*x509.Certificate{none, with, root}, false},
		{"signer has other EKU", []*x509.Certificate{other, with, root}, false},
		{"CA has other EKU", []*x509.Certificate{with, other, root}, false},
	} {
		if got := chainCanSignRootList(test.chain); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

// The disallowed certificate list has a valid signature from the same
// signer as authroot.stl, but must not be accepted as a root list.
func TestVerifyWrongListType(t *testing.T) {
	der := readTestdata(t, "disallowedcert-20261019.stl")
	data, err := parseSignedData(der)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := data.verifySignature()
	if err != nil {
		t.Fatal(err)
	}
	roots, err := microsoftRoots()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySigner(signers[0], data.certs, roots, date(2026, 10, 19)); err != nil {
		t.Fatalf("disallowed list is not validly signed, so this test is not testing anything: %s", err)
	}
	_, err = ParseAuthrootstl(der)
	expectError(t, "disallowed list", err, "not a root list")
}
