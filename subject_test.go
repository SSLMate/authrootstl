package authrootstl

import (
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"
)

var (
	oidServerAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidClientAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidOCSPSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
)

func date(year int, month time.Month, day int) time.Time {
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

func loadTestCTL(t *testing.T) *CTL {
	t.Helper()
	der, err := os.ReadFile("testdata/authroot-20261107.stl")
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := ParseAuthrootstl(der)
	if err != nil {
		t.Fatal(err)
	}
	return ctl
}

func findSubject(t *testing.T, ctl *CTL, sha1Hex string) *Subject {
	t.Helper()
	for i := range ctl.Subjects {
		if hex.EncodeToString(ctl.Subjects[i].SHA1[:]) == sha1Hex {
			return &ctl.Subjects[i]
		}
	}
	t.Fatalf("subject %s not found", sha1Hex)
	return nil
}

func TestParseSubjects(t *testing.T) {
	ctl := loadTestCTL(t)
	now := date(2026, 11, 27)

	if got := ctl.SequenceNumber.Text(16); got != "1401dd6e6c9f12da4a" {
		t.Errorf("sequence number = %s", got)
	}
	if len(ctl.Subjects) != 545 {
		t.Errorf("len(Subjects) = %d, want 545", len(ctl.Subjects))
	}
	if len(ctl.CTLogs) == 0 {
		t.Errorf("no CT logs parsed")
	}

	var trusted, withNotBefore, withEV int
	for i := range ctl.Subjects {
		subject := &ctl.Subjects[i]
		if len(subject.SHA256) != 32 {
			t.Errorf("%x: missing SHA-256", subject.SHA1)
		}
		if subject.FriendlyName == "" {
			t.Errorf("%x: missing friendly name", subject.SHA1)
		}
		if !subject.TrustedFor(oidServerAuth, now) {
			continue
		}
		trusted++
		if !subject.NotBeforeFor(oidServerAuth).IsZero() {
			withNotBefore++
		}
		if len(subject.EVPolicies) > 0 {
			withEV++
		}
	}
	if trusted != 229 {
		t.Errorf("%d subjects trusted for server auth, want 229", trusted)
	}
	if withNotBefore != 50 {
		t.Errorf("%d trusted subjects with server auth NotBefore, want 50", withNotBefore)
	}
	if withEV == 0 {
		t.Errorf("no trusted subjects with EV policies")
	}
	t.Logf("trusted=%d withNotBefore=%d withEV=%d", trusted, withNotBefore, withEV)

	// Cases from Microsoft's deployment notices
	notices := []struct {
		name      string
		sha1      string
		trusted   bool
		notBefore time.Time
	}{
		// Feb 2020: OCSP EKU disallowed; Feb 2024: root disabled
		{"Hongkong Post Root CA 1", "d6daa8208d09d2154d24b52fcb346eb258b28a58", false, time.Time{}},
		// June 2019: server auth EKU removed
		{"Certplus Root CA G1", "22fdd0b7fda24e0dac492ca0aca67b6a1fe3f766", false, time.Time{}},
		// Aug 2021: server auth EKU disallowed
		{"Saudi National Root CA", "8351509b7df8cfe87bae62aeb9b03a52f4e62c79", false, time.Time{}},
		// Apr 2026: root disabled
		{"Chambers of Commerce Root", "6e3a55a4190c195c93843cc0db722e313061f0b1", false, time.Time{}},
		// Aug 2025: server auth NotBefore
		{"MULTICERT Root Certification Authority 01", "46af7a31b599460d469d6041145b13651df9170a", true, date(2025, 9, 15)},
		// Aug 2026: fully NotBefore
		{"Visa Public RSA Root CA", "82ef4c64f057ca0038f0db5b76c24b654d7cda78", true, date(2026, 9, 15)},
		// Aug 2026: code signing NotBefore only
		{"SECOM_SCRoot2", "5f3b8cf2f810b37d78b4ceec1919c37334b9c774", true, time.Time{}},
		// Apr 2022: NotBefore property removed (empty not before filetime)
		{"Certinomis - Root CA", "9d70bb01a5a4a018112ef71c01b932c534e788a8", true, time.Time{}},
		// May 2019 and Feb 2021: NotBefore; never disabled (empty disallowed filetime)
		{"thawte Primary Root CA", "91c6d6ee3e8ac86384e548c299295c756c817b81", true, date(2021, 2, 1)},
	}
	for _, test := range notices {
		subject := findSubject(t, ctl, test.sha1)
		if got := subject.TrustedFor(oidServerAuth, now); got != test.trusted {
			t.Errorf("%s: TrustedFor = %v, want %v", test.name, got, test.trusted)
		}
		if !test.trusted {
			continue
		}
		if got := subject.NotBeforeFor(oidServerAuth); !got.Equal(test.notBefore) {
			t.Errorf("%s: NotBeforeFor = %s, want %s", test.name, got, test.notBefore)
		}
	}

	// GlobalSign Root CA - R6: fully trusted for server auth; OCSP signing disabled outright
	r6 := findSubject(t, ctl, "8094640eb5a7a1ca119c1fddd59f810263a7fbd1")
	if r6.FriendlyName != "GlobalSign Root CA - R6" {
		t.Errorf("R6 friendly name = %q", r6.FriendlyName)
	}
	if got := hex.EncodeToString(r6.SHA256); got != "2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69" {
		t.Errorf("R6 SHA-256 = %s", got)
	}
	if !r6.TrustedFor(oidServerAuth, now) {
		t.Errorf("R6 not trusted for server auth")
	}
	if r6.TrustedFor(oidOCSPSigning, now) {
		t.Errorf("R6 trusted for OCSP signing")
	}
	if got := r6.NotBeforeFor(oidServerAuth); !got.IsZero() {
		t.Errorf("R6 server auth NotBefore = %s", got)
	}
	if got := r6.NotBeforeFor(oidOCSPSigning); !got.Equal(date(2021, 8, 1)) {
		t.Errorf("R6 OCSP signing NotBefore = %s", got)
	}
	if got, want := fmt.Sprint(r6.EVPolicies), "[1.3.6.1.4.1.4146.1.1 1.3.6.1.4.1.4146.1.2 2.23.140.1.1 2.23.140.1.3]"; got != want {
		t.Errorf("R6 EV policies = %s, want %s", got, want)
	}
}

func TestSubjectTrust(t *testing.T) {
	var (
		before = date(2025, 1, 1)
		cutoff = date(2025, 9, 15)
		after  = date(2026, 1, 1)
		ekus   = []asn1.ObjectIdentifier{oidServerAuth, oidClientAuth}
	)
	tests := []struct {
		name    string
		subject Subject
		eku     asn1.ObjectIdentifier
		at      time.Time
		trusted bool
	}{
		{"no properties", Subject{}, oidServerAuth, after, true},
		{"eku listed", Subject{EKUs: ekus}, oidServerAuth, after, true},
		{"eku not listed", Subject{EKUs: ekus}, oidOCSPSigning, after, false},
		{"empty eku list", Subject{EKUs: []asn1.ObjectIdentifier{}}, oidServerAuth, after, false},
		{"before disable", Subject{EKUs: ekus, DisabledAt: cutoff}, oidServerAuth, before, true},
		{"at disable", Subject{EKUs: ekus, DisabledAt: cutoff}, oidServerAuth, cutoff, false},
		{"after disable", Subject{EKUs: ekus, DisabledAt: cutoff}, oidServerAuth, after, false},
		{"other eku disallowed, before disable", Subject{EKUs: ekus, DisabledAt: cutoff, DisabledEKUs: []asn1.ObjectIdentifier{oidClientAuth}}, oidServerAuth, before, true},
		{"other eku disallowed, after disable", Subject{EKUs: ekus, DisabledAt: cutoff, DisabledEKUs: []asn1.ObjectIdentifier{oidClientAuth}}, oidServerAuth, after, false},
		{"this eku disallowed, before disable", Subject{EKUs: ekus, DisabledAt: cutoff, DisabledEKUs: []asn1.ObjectIdentifier{oidServerAuth}}, oidServerAuth, before, false},
		{"this eku disallowed, after disable", Subject{EKUs: ekus, DisabledAt: cutoff, DisabledEKUs: []asn1.ObjectIdentifier{oidServerAuth}}, oidServerAuth, after, false},
		{"eku disallowed without date", Subject{EKUs: ekus, DisabledEKUs: []asn1.ObjectIdentifier{oidServerAuth}}, oidServerAuth, before, false},
		{"other eku disallowed without date", Subject{EKUs: ekus, DisabledEKUs: []asn1.ObjectIdentifier{oidClientAuth}}, oidServerAuth, before, true},
		{"not before does not affect trust", Subject{EKUs: ekus, NotBefore: cutoff}, oidServerAuth, after, true},
	}
	for _, test := range tests {
		if got := test.subject.TrustedFor(test.eku, test.at); got != test.trusted {
			t.Errorf("%s: TrustedFor = %v, want %v", test.name, got, test.trusted)
		}
	}

	notBeforeTests := []struct {
		name    string
		subject Subject
		want    time.Time
	}{
		{"absent", Subject{}, time.Time{}},
		{"all ekus", Subject{NotBefore: cutoff}, cutoff},
		{"this eku", Subject{NotBefore: cutoff, NotBeforeEKUs: []asn1.ObjectIdentifier{oidServerAuth}}, cutoff},
		{"other eku", Subject{NotBefore: cutoff, NotBeforeEKUs: []asn1.ObjectIdentifier{oidClientAuth}}, time.Time{}},
		{"ekus without date", Subject{NotBeforeEKUs: []asn1.ObjectIdentifier{oidServerAuth}}, time.Time{}},
	}
	for _, test := range notBeforeTests {
		if got := test.subject.NotBeforeFor(oidServerAuth); !got.Equal(test.want) {
			t.Errorf("%s: NotBeforeFor = %s, want %s", test.name, got, test.want)
		}
	}
}

func TestParseFiletime(t *testing.T) {
	// 2025-09-15T00:00:00Z
	value, _ := hex.DecodeString("0000e4add325dc01")
	got, err := parseFiletime(value)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(date(2025, 9, 15)) {
		t.Errorf("parseFiletime = %s", got)
	}
	if got, err := parseFiletime(nil); err != nil || !got.IsZero() {
		t.Errorf("parseFiletime(nil) = %s, %v", got, err)
	}
	if _, err := parseFiletime([]byte{1, 2, 3}); err == nil {
		t.Errorf("parseFiletime accepted a 3 byte value")
	}
}

func oidList(oids ...asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	return oids
}
