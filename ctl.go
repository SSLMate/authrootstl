/*
 * Copyright (C) 2025 Opsmate, Inc.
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

// Package authrootstl contains functions for parsing Microsoft's authroot.stl file
package authrootstl

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type CTL struct {
	SequenceNumber big.Int
	EffectiveDate  time.Time
	CTLogsVersion  []int32
	CTLogs         [][]byte
	Subjects       []Subject
}

// ParseAuthrootstl parses authroot.stl.  It returns an error unless
// the file is a root list with a valid signature from Microsoft.
//
// Note that an old authroot.stl continues to have a valid signature:
// the signer's certificate is validated as of the list's effective date,
// since it is short-lived and there is no timestamp.  To prevent rollback,
// the caller should compare EffectiveDate with that of the last list it
// accepted.
func ParseAuthrootstl(der cryptobyte.String) (*CTL, error) {
	roots, err := microsoftRoots()
	if err != nil {
		return nil, err
	}
	return parseAuthrootstl(der, false, func(signer *x509.Certificate, intermediates []*x509.Certificate, at time.Time) error {
		return verifySigner(signer, intermediates, roots, at)
	})
}

// ParseArchivedAuthrootstl is like ParseAuthrootstl, except that it
// can also parse versions of authroot.stl from before 2020, which were
// signed using SHA-1 by certificates that chain, through certificates
// signed using SHA-1 or MD5, to Microsoft roots that have since expired.
//
// SHA-1 and MD5 are not collision resistant, so this must only be
// used for an authroot.stl which is known to be old, such as one from
// an archive.  Never use it for a newly-downloaded authroot.stl.
func ParseArchivedAuthrootstl(der cryptobyte.String) (*CTL, error) {
	roots, err := parseEmbeddedCerts(microsoftRoot2010, microsoftRoot2001, microsoftRoot1997)
	if err != nil {
		return nil, err
	}
	extraIntermediates, err := parseEmbeddedCerts(microsoftCTLPCA2009)
	if err != nil {
		return nil, err
	}
	return parseAuthrootstl(der, true, func(signer *x509.Certificate, intermediates []*x509.Certificate, at time.Time) error {
		return verifyArchivedSigner(signer, slices.Concat(intermediates, extraIntermediates), roots, at)
	})
}

type verifySignerFunc func(signer *x509.Certificate, intermediates []*x509.Certificate, at time.Time) error

func parseAuthrootstl(der cryptobyte.String, allowSHA1 bool, verifySigner verifySignerFunc) (*CTL, error) {
	data, err := parseSignedData(der)
	if err != nil {
		return nil, fmt.Errorf("error parsing PKCS#7: %w", err)
	}
	signers, err := data.verifySignature(allowSHA1)
	if err != nil {
		return nil, fmt.Errorf("error verifying signature: %w", err)
	}
	// The signature is now known to be valid, but not that it's from a
	// trusted signer, because verifying that requires the CTL's effective
	// date.  The CTL must not be returned until the signer has been verified.
	ctl, err := parseCTL(data.content)
	if err != nil {
		return nil, fmt.Errorf("error parsing CTL: %w", err)
	}
	var errs []error
	for _, signer := range signers {
		err := verifySigner(signer, data.certs, ctl.EffectiveDate)
		if err == nil {
			return ctl, nil
		}
		errs = append(errs, fmt.Errorf("error verifying signer %q: %w", signer.Subject, err))
	}
	return nil, errors.Join(errs...)
}

func parseCTL(der cryptobyte.String) (*CTL, error) {
	ctl := new(CTL)
	var sequence cryptobyte.String
	if !der.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed SEQUENCE")
	} else if !der.Empty() {
		return nil, fmt.Errorf("trailing bytes after SEQUENCE")
	}
	var subjectUsage cryptobyte.String
	if !sequence.ReadASN1Element(&subjectUsage, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed subject usage SEQUENCE")
	}
	// Microsoft signs other kinds of CTLs, such as the list of disallowed
	// certificates, with the same key, so make sure this is a root list.
	if usages, err := parseEnhkeyUsage(subjectUsage); err != nil {
		return nil, fmt.Errorf("malformed subject usage: %w", err)
	} else if len(usages) != 1 || !usages[0].Equal(oidRootListSigner) {
		return nil, fmt.Errorf("subject usage is %v instead of root list signer; not a root list", usages)
	}
	if !sequence.ReadASN1Integer(&ctl.SequenceNumber) {
		return nil, fmt.Errorf("malformed sequence number INTEGER")
	}
	if !sequence.ReadASN1UTCTime(&ctl.EffectiveDate) {
		return nil, fmt.Errorf("malformed effective date UTCTIME")
	}
	if !sequence.SkipASN1(cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed algorithm identifier SEQUENCE")
	}
	var entries cryptobyte.String
	if !sequence.ReadASN1(&entries, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed entries SEQUENCE")
	}
	var err error
	ctl.Subjects, err = parseSubjects(entries)
	if err != nil {
		return nil, fmt.Errorf("error parsing entries: %w", err)
	}
	var extensions cryptobyte.String
	var hasExtensions bool
	if !sequence.ReadOptionalASN1(&extensions, &hasExtensions, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("malformed extensions SEQUENCE")
	}
	if hasExtensions {
		if !extensions.ReadASN1(&extensions, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed inner extensions SEQUENCE")
		}
		for !extensions.Empty() {
			var extension cryptobyte.String
			if !extensions.ReadASN1(&extension, cryptobyte_asn1.SEQUENCE) {
				return nil, fmt.Errorf("malformed extension SEQUENCE")
			}
			var id asn1.ObjectIdentifier
			if !extension.ReadASN1ObjectIdentifier(&id) {
				return nil, fmt.Errorf("malformed extension OBJECT IDENTIFIER")
			}
			if !extension.SkipOptionalASN1(cryptobyte_asn1.BOOLEAN) {
				return nil, fmt.Errorf("malformed extension BOOLEAN")
			}
			var value cryptobyte.String
			if !extension.ReadASN1(&value, cryptobyte_asn1.OCTET_STRING) {
				return nil, fmt.Errorf("malformed extension OCTET STRING")
			}
			switch {
			case id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 52}):
				var err error
				ctl.CTLogsVersion, ctl.CTLogs, err = parseCTLogs(value)
				if err != nil {
					return nil, fmt.Errorf("error parsing CT logs extension: %w", err)
				}
			}
		}
	}

	return ctl, nil
}

func parseCTLogs(der cryptobyte.String) ([]int32, [][]byte, error) {
	var sequence cryptobyte.String
	if !der.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) {
		return nil, nil, fmt.Errorf("malformed SEQUENCE")
	} else if !der.Empty() {
		return nil, nil, fmt.Errorf("trailing bytes after SEQUENCE")
	}
	var versionSequence cryptobyte.String
	if !sequence.ReadASN1(&versionSequence, cryptobyte_asn1.SEQUENCE) {
		return nil, nil, fmt.Errorf("malformed version SEQUENCE")
	}
	var version []int32
	for !versionSequence.Empty() {
		var i int32
		if !versionSequence.ReadASN1Integer(&i) {
			return nil, nil, fmt.Errorf("version SEQUENCE contains malformed INTEGER")
		}
		version = append(version, i)
	}
	var pubkeys [][]byte
	for !sequence.Empty() {
		var spki cryptobyte.String
		if !sequence.ReadASN1Element(&spki, cryptobyte_asn1.SEQUENCE) {
			return nil, nil, fmt.Errorf("malformed SPKI SEQUENCE")
		}
		pubkeys = append(pubkeys, []byte(spki))
	}
	return version, pubkeys, nil
}
