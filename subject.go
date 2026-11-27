/*
 * Copyright (C) 2026 Opsmate, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 * Except as contained in this notice, the name(s) of the above copyright
 * holders shall not be used in advertising or otherwise to promote the
 * sale, use or other dealings in this Software without prior written
 * authorization
 */

package authrootstl

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Subject attributes are identified by the OID 1.3.6.1.4.1.311.10.11.N,
// where N is the numeric value of a CryptoAPI CERT_*_PROP_ID constant.
var oidCertPropIDPrefix = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 11}

const (
	propEnhkeyUsage                  = 9    // CERT_ENHKEY_USAGE_PROP_ID
	propFriendlyName                 = 11   // CERT_FRIENDLY_NAME_PROP_ID
	propRootProgramCertPolicies      = 83   // CERT_ROOT_PROGRAM_CERT_POLICIES_PROP_ID
	propAuthRootSHA256Hash           = 98   // CERT_AUTH_ROOT_SHA256_HASH_PROP_ID
	propDisallowedFiletime           = 104  // CERT_DISALLOWED_FILETIME_PROP_ID
	propDisallowedEnhkeyUsage        = 122  // CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID
	propNotBeforeFiletime            = 126  // CERT_NOT_BEFORE_FILETIME_PROP_ID
	propNotBeforeEnhkeyUsage         = 127  // CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID
	rootProgramFlagOrg          byte = 0x80 // CERT_ROOT_PROGRAM_FLAG_ORG
	rootProgramFlagLSC          byte = 0x40 // CERT_ROOT_PROGRAM_FLAG_LSC
)

// szOID_ROOT_PROGRAM_FLAGS
var oidRootProgramFlags = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 1, 1}

// Subject is a root certificate listed in the CTL, along with the
// properties that determine how it is trusted.
//
// Microsoft does not document how the properties are encoded.  The
// interpretation here was determined by comparing authroot.stl with the
// Trusted Root Program's deployment notices and deprecation definitions at
// https://github.com/TrustedRootProgram/Program-Requirements
type Subject struct {
	// SHA-1 fingerprint of the certificate.
	SHA1 [20]byte

	// SHA-256 fingerprint of the certificate; nil if not specified.
	SHA256 []byte

	FriendlyName string

	// The EKUs for which the certificate is trusted.  nil (as opposed
	// to empty) if the property is absent, which means the certificate
	// is trusted for all EKUs.
	EKUs []asn1.ObjectIdentifier

	// If non-zero, the certificate is not trusted for any EKU as of
	// this time ("Disable" in Microsoft's terminology).
	DisabledAt time.Time

	// EKUs for which the certificate is not trusted at any time, even
	// if listed in EKUs ("EKU Removal" in Microsoft's terminology).
	// This is independent of DisabledAt.
	DisabledEKUs []asn1.ObjectIdentifier

	// If non-zero, certificates issued after this time are not trusted.
	// If NotBeforeEKUs is non-nil, this only applies to the listed EKUs.
	//
	// There is only one time for all EKUs: when Microsoft applies
	// NotBefore to additional EKUs of a root, the time that was
	// previously in effect for the other EKUs is replaced.
	NotBefore     time.Time
	NotBeforeEKUs []asn1.ObjectIdentifier

	// Certificate policies which Microsoft recognizes as denoting
	// Extended Validation when the certificate chains to this root.
	EVPolicies []asn1.ObjectIdentifier
}

func containsOID(oids []asn1.ObjectIdentifier, oid asn1.ObjectIdentifier) bool {
	for _, o := range oids {
		if o.Equal(oid) {
			return true
		}
	}
	return false
}

// DisabledFor reports whether the subject has been (or will be) disabled
// for the given EKU.  If so, the subject is not trusted for the EKU as
// of the returned time; a zero time means it is not trusted at any time.
//
// DisabledFor does not consider whether the subject was ever allowed
// for the EKU in the first place; see [Subject.TrustedFor].
func (s *Subject) DisabledFor(eku asn1.ObjectIdentifier) (time.Time, bool) {
	if containsOID(s.DisabledEKUs, eku) {
		return time.Time{}, true
	}
	if !s.DisabledAt.IsZero() {
		return s.DisabledAt, true
	}
	return time.Time{}, false
}

// TrustedFor reports whether the subject is a trust anchor for the given
// EKU at the given time.  It does not consider the NotBefore constraint,
// which depends on the certificate being validated; see
// [Subject.NotBeforeFor].
func (s *Subject) TrustedFor(eku asn1.ObjectIdentifier, at time.Time) bool {
	if s.EKUs != nil && !containsOID(s.EKUs, eku) {
		return false
	}
	if disabledAt, disabled := s.DisabledFor(eku); disabled && !at.Before(disabledAt) {
		return false
	}
	return true
}

// NotBeforeFor returns the time after which newly-issued certificates
// are not trusted for the given EKU, or the zero time if there is no such
// constraint.
func (s *Subject) NotBeforeFor(eku asn1.ObjectIdentifier) time.Time {
	if s.NotBefore.IsZero() {
		return time.Time{}
	}
	if s.NotBeforeEKUs != nil && !containsOID(s.NotBeforeEKUs, eku) {
		return time.Time{}
	}
	return s.NotBefore
}

func parseSubjects(entries cryptobyte.String) ([]Subject, error) {
	var subjects []Subject
	for !entries.Empty() {
		var entry cryptobyte.String
		if !entries.ReadASN1(&entry, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed entry SEQUENCE at index %d", len(subjects))
		}
		subject, err := parseSubject(entry)
		if err != nil {
			return nil, fmt.Errorf("error parsing entry at index %d: %w", len(subjects), err)
		}
		subjects = append(subjects, *subject)
	}
	return subjects, nil
}

func parseSubject(entry cryptobyte.String) (*Subject, error) {
	subject := new(Subject)

	var identifier cryptobyte.String
	if !entry.ReadASN1(&identifier, cryptobyte_asn1.OCTET_STRING) {
		return nil, fmt.Errorf("malformed subject identifier OCTET STRING")
	}
	if len(identifier) != len(subject.SHA1) {
		return nil, fmt.Errorf("subject identifier has unexpected length %d", len(identifier))
	}
	copy(subject.SHA1[:], identifier)

	var attributes cryptobyte.String
	var hasAttributes bool
	if !entry.ReadOptionalASN1(&attributes, &hasAttributes, cryptobyte_asn1.SET) {
		return nil, fmt.Errorf("malformed attributes SET")
	}
	if !entry.Empty() {
		return nil, fmt.Errorf("trailing bytes after attributes SET")
	}
	for !attributes.Empty() {
		var attribute cryptobyte.String
		if !attributes.ReadASN1(&attribute, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed attribute SEQUENCE")
		}
		var id asn1.ObjectIdentifier
		if !attribute.ReadASN1ObjectIdentifier(&id) {
			return nil, fmt.Errorf("malformed attribute OBJECT IDENTIFIER")
		}
		var values cryptobyte.String
		if !attribute.ReadASN1(&values, cryptobyte_asn1.SET) {
			return nil, fmt.Errorf("malformed attribute %s values SET", id)
		}
		var value cryptobyte.String
		if !values.ReadASN1(&value, cryptobyte_asn1.OCTET_STRING) {
			return nil, fmt.Errorf("malformed attribute %s value OCTET STRING", id)
		}
		if !values.Empty() {
			return nil, fmt.Errorf("attribute %s has more than one value", id)
		}
		if len(id) != len(oidCertPropIDPrefix)+1 || !id[:len(oidCertPropIDPrefix)].Equal(oidCertPropIDPrefix) {
			continue
		}
		if err := subject.parseProperty(id[len(oidCertPropIDPrefix)], value); err != nil {
			return nil, fmt.Errorf("error parsing attribute %s: %w", id, err)
		}
	}
	return subject, nil
}

func (subject *Subject) parseProperty(propID int, value cryptobyte.String) error {
	var err error
	switch propID {
	case propEnhkeyUsage:
		subject.EKUs, err = parseEnhkeyUsage(value)
	case propFriendlyName:
		subject.FriendlyName, err = parseWideString(value)
	case propRootProgramCertPolicies:
		subject.EVPolicies, err = parseEVPolicies(value)
	case propAuthRootSHA256Hash:
		if len(value) != 32 {
			return fmt.Errorf("SHA-256 hash has unexpected length %d", len(value))
		}
		subject.SHA256 = []byte(value)
	case propDisallowedFiletime:
		// Like the not before filetime, this is empty if not in effect
		subject.DisabledAt, err = parseFiletime(value)
	case propDisallowedEnhkeyUsage:
		subject.DisabledEKUs, err = parseEnhkeyUsage(value)
	case propNotBeforeFiletime:
		// Empty if Microsoft has removed the NotBefore status from the root
		subject.NotBefore, err = parseFiletime(value)
	case propNotBeforeEnhkeyUsage:
		subject.NotBeforeEKUs, err = parseEnhkeyUsage(value)
	}
	return err
}

// parseEnhkeyUsage parses a SEQUENCE OF OBJECT IDENTIFIER.  The result
// is never nil.
func parseEnhkeyUsage(der cryptobyte.String) ([]asn1.ObjectIdentifier, error) {
	var sequence cryptobyte.String
	if !der.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed SEQUENCE")
	} else if !der.Empty() {
		return nil, fmt.Errorf("trailing bytes after SEQUENCE")
	}
	oids := []asn1.ObjectIdentifier{}
	for !sequence.Empty() {
		var oid asn1.ObjectIdentifier
		if !sequence.ReadASN1ObjectIdentifier(&oid) {
			return nil, fmt.Errorf("malformed OBJECT IDENTIFIER")
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

// parseFiletime parses a Windows FILETIME: a little-endian count of 100ns
// intervals since 1601-01-01 UTC.  An empty or all-zero value yields the
// zero time.
func parseFiletime(value []byte) (time.Time, error) {
	if len(value) == 0 {
		return time.Time{}, nil
	}
	if len(value) != 8 {
		return time.Time{}, fmt.Errorf("FILETIME has unexpected length %d", len(value))
	}
	const epochDifference = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	filetime := binary.LittleEndian.Uint64(value)
	if filetime == 0 {
		return time.Time{}, nil
	}
	return time.Unix(int64(filetime/1e7)-epochDifference, int64(filetime%1e7)*100).UTC(), nil
}

// parseWideString parses a NUL-terminated UTF-16LE string.
func parseWideString(value []byte) (string, error) {
	if len(value)%2 != 0 {
		return "", fmt.Errorf("wide string has odd length %d", len(value))
	}
	units := make([]uint16, 0, len(value)/2)
	for i := 0; i < len(value); i += 2 {
		unit := binary.LittleEndian.Uint16(value[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units)), nil
}

// parseEVPolicies parses a CertificatePolicies structure, returning the
// policies which have a szOID_ROOT_PROGRAM_FLAGS qualifier with both the
// ORG and LSC flags set, which is how CryptoAPI recognizes EV policies.
func parseEVPolicies(der cryptobyte.String) ([]asn1.ObjectIdentifier, error) {
	var policies cryptobyte.String
	if !der.ReadASN1(&policies, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed policies SEQUENCE")
	} else if !der.Empty() {
		return nil, fmt.Errorf("trailing bytes after policies SEQUENCE")
	}
	var evPolicies []asn1.ObjectIdentifier
	for !policies.Empty() {
		var policy cryptobyte.String
		if !policies.ReadASN1(&policy, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed policy SEQUENCE")
		}
		var policyID asn1.ObjectIdentifier
		if !policy.ReadASN1ObjectIdentifier(&policyID) {
			return nil, fmt.Errorf("malformed policy OBJECT IDENTIFIER")
		}
		var qualifiers cryptobyte.String
		var hasQualifiers bool
		if !policy.ReadOptionalASN1(&qualifiers, &hasQualifiers, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed policy qualifiers SEQUENCE")
		}
		isEV := false
		for !qualifiers.Empty() {
			var qualifier cryptobyte.String
			if !qualifiers.ReadASN1(&qualifier, cryptobyte_asn1.SEQUENCE) {
				return nil, fmt.Errorf("malformed policy qualifier SEQUENCE")
			}
			var qualifierID asn1.ObjectIdentifier
			if !qualifier.ReadASN1ObjectIdentifier(&qualifierID) {
				return nil, fmt.Errorf("malformed policy qualifier OBJECT IDENTIFIER")
			}
			if !qualifierID.Equal(oidRootProgramFlags) {
				continue
			}
			var flags asn1.BitString
			if !qualifier.ReadASN1BitString(&flags) {
				return nil, fmt.Errorf("malformed root program flags BIT STRING")
			}
			const evFlags = rootProgramFlagOrg | rootProgramFlagLSC
			if len(flags.Bytes) > 0 && flags.Bytes[0]&evFlags == evFlags {
				isEV = true
			}
		}
		if isEV {
			evPolicies = append(evPolicies, policyID)
		}
	}
	return evPolicies, nil
}
