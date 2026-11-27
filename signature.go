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
	"bytes"
	"crypto"
	_ "crypto/md5"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Microsoft Root Certificate Authority 2010, the root of the certificate
// chain which signs authroot.stl.  Expires 2035-06-23.
//
//go:embed roots/MicRooCerAut_2010-06-23.crt
var microsoftRoot2010 []byte

func microsoftRoots() (*x509.CertPool, error) {
	root, err := x509.ParseCertificate(microsoftRoot2010)
	if err != nil {
		return nil, fmt.Errorf("error parsing embedded root certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool, nil
}

// Certificates for verifying versions of authroot.stl from before 2020.
// Only used by ParseArchivedAuthrootstl.
var (
	// Microsoft Root Certificate Authority, valid 2001-2021
	//go:embed archive/MicrosoftRootCert.crt
	microsoftRoot2001 []byte

	// Microsoft Root Authority, valid 1997-2020
	//go:embed archive/MicrosoftRootAuthority.crt
	microsoftRoot1997 []byte

	// Microsoft Certificate Trust List PCA, valid 2009-2019, issued by
	// Microsoft Root Certificate Authority.  This is not a trust anchor;
	// it's here because a couple versions of authroot.stl that were signed
	// by a certificate which it issued don't include it.
	//go:embed archive/MicCerTruLisPCA_2009-04-02.crt
	microsoftCTLPCA2009 []byte
)

func parseEmbeddedCerts(ders ...[]byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("error parsing embedded certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	oidCTL            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 1}    // szOID_CTL
	oidRootListSigner = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 9} // szOID_ROOT_LIST_SIGNER

	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type digestAlgorithm struct {
	hash   crypto.Hash
	digest asn1.ObjectIdentifier
	rsa    asn1.ObjectIdentifier // the corresponding shaXXXWithRSAEncryption
}

// SHA-1 is deliberately not included
var digestAlgorithms = []digestAlgorithm{
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}},
}

// Only for ParseArchivedAuthrootstl
var sha1DigestAlgorithm = digestAlgorithm{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}}

// signedData is a parsed PKCS#7 SignedData whose content is a CTL.
type signedData struct {
	// The DER encoding of the content (the CTL), including tag and length.
	content cryptobyte.String

	certs       []*x509.Certificate
	signerInfos []cryptobyte.String
}

func parseSignedData(der cryptobyte.String) (*signedData, error) {
	var contentInfo cryptobyte.String
	if !der.ReadASN1(&contentInfo, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed ContentInfo SEQUENCE")
	} else if !der.Empty() {
		return nil, fmt.Errorf("trailing bytes after ContentInfo SEQUENCE")
	}
	var contentType asn1.ObjectIdentifier
	if !contentInfo.ReadASN1ObjectIdentifier(&contentType) {
		return nil, fmt.Errorf("malformed content type OBJECT IDENTIFIER")
	}
	if !contentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("content type is %s instead of SignedData", contentType)
	}
	var sequence cryptobyte.String
	if !contentInfo.ReadASN1(&sequence, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("malformed explicit SignedData")
	} else if !contentInfo.Empty() {
		return nil, fmt.Errorf("trailing bytes after explicit SignedData")
	}
	if !sequence.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed SignedData SEQUENCE")
	}
	if !sequence.SkipASN1(cryptobyte_asn1.INTEGER) {
		return nil, fmt.Errorf("malformed version INTEGER")
	}
	if !sequence.SkipASN1(cryptobyte_asn1.SET) {
		return nil, fmt.Errorf("malformed digest algorithms SET")
	}

	var encapsulated cryptobyte.String
	if !sequence.ReadASN1(&encapsulated, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed encapsulated content SEQUENCE")
	}
	var encapsulatedType asn1.ObjectIdentifier
	if !encapsulated.ReadASN1ObjectIdentifier(&encapsulatedType) {
		return nil, fmt.Errorf("malformed encapsulated content type OBJECT IDENTIFIER")
	}
	if !encapsulatedType.Equal(oidCTL) {
		return nil, fmt.Errorf("encapsulated content type is %s instead of CTL", encapsulatedType)
	}
	var explicitContent cryptobyte.String
	if !encapsulated.ReadASN1(&explicitContent, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("malformed explicit encapsulated content")
	} else if !encapsulated.Empty() {
		return nil, fmt.Errorf("trailing bytes after explicit encapsulated content")
	}
	data := new(signedData)
	if !explicitContent.ReadASN1Element(&data.content, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed encapsulated content")
	} else if !explicitContent.Empty() {
		return nil, fmt.Errorf("trailing bytes after encapsulated content")
	}

	var certs cryptobyte.String
	var hasCerts bool
	if !sequence.ReadOptionalASN1(&certs, &hasCerts, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("malformed certificates")
	}
	if hasCerts {
		var err error
		data.certs, err = x509.ParseCertificates(certs)
		if err != nil {
			return nil, fmt.Errorf("error parsing certificates: %w", err)
		}
	}
	if !sequence.SkipOptionalASN1(cryptobyte_asn1.Tag(1).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("malformed CRLs")
	}

	var signerInfos cryptobyte.String
	if !sequence.ReadASN1(&signerInfos, cryptobyte_asn1.SET) {
		return nil, fmt.Errorf("malformed signer infos SET")
	} else if !sequence.Empty() {
		return nil, fmt.Errorf("trailing bytes after signer infos SET")
	}
	for !signerInfos.Empty() {
		var signerInfo cryptobyte.String
		if !signerInfos.ReadASN1(&signerInfo, cryptobyte_asn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed signer info SEQUENCE")
		}
		data.signerInfos = append(data.signerInfos, signerInfo)
	}
	return data, nil
}

// verifySignature checks that at least one signer info is a valid
// signature over the content.  It returns the certificates of the
// signers whose signatures are valid.  It is the caller's responsibility
// to decide if any of those certificates are trusted; see verifySigner.
//
// SHA-1 signatures are only accepted if allowSHA1 is true.
func (data *signedData) verifySignature(allowSHA1 bool) ([]*x509.Certificate, error) {
	if len(data.signerInfos) == 0 {
		return nil, fmt.Errorf("not signed")
	}
	var signers []*x509.Certificate
	var errs []error
	for i, signerInfo := range data.signerInfos {
		signer, err := data.verifySignerInfo(signerInfo, allowSHA1)
		if err != nil {
			errs = append(errs, fmt.Errorf("signer %d: %w", i, err))
			continue
		}
		signers = append(signers, signer)
	}
	if len(signers) == 0 {
		return nil, errors.Join(errs...)
	}
	return signers, nil
}

func (data *signedData) verifySignerInfo(signerInfo cryptobyte.String, allowSHA1 bool) (*x509.Certificate, error) {
	if !signerInfo.SkipASN1(cryptobyte_asn1.INTEGER) {
		return nil, fmt.Errorf("malformed version INTEGER")
	}

	var issuerAndSerial, issuer cryptobyte.String
	var serial big.Int
	if !signerInfo.ReadASN1(&issuerAndSerial, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed issuer and serial number SEQUENCE")
	}
	if !issuerAndSerial.ReadASN1Element(&issuer, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed issuer SEQUENCE")
	}
	if !issuerAndSerial.ReadASN1Integer(&serial) {
		return nil, fmt.Errorf("malformed serial number INTEGER")
	}

	digestAlgorithm, err := readAlgorithmIdentifier(&signerInfo)
	if err != nil {
		return nil, fmt.Errorf("malformed digest algorithm: %w", err)
	}

	var signedAttrs cryptobyte.String
	if !signerInfo.ReadASN1Element(&signedAttrs, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		// If there were no signed attributes, the signature would be directly over the
		// content, but Microsoft doesn't do that so there's no reason to support it.
		return nil, fmt.Errorf("missing or malformed signed attributes")
	}

	signatureAlgorithm, err := readAlgorithmIdentifier(&signerInfo)
	if err != nil {
		return nil, fmt.Errorf("malformed signature algorithm: %w", err)
	}

	var signature cryptobyte.String
	if !signerInfo.ReadASN1(&signature, cryptobyte_asn1.OCTET_STRING) {
		return nil, fmt.Errorf("malformed signature OCTET STRING")
	}

	algorithms := digestAlgorithms
	if allowSHA1 {
		algorithms = append(slices.Clip(algorithms), sha1DigestAlgorithm)
	}
	var hash crypto.Hash
	for _, alg := range algorithms {
		if alg.digest.Equal(digestAlgorithm) {
			if !signatureAlgorithm.Equal(oidRSAEncryption) && !signatureAlgorithm.Equal(alg.rsa) {
				return nil, fmt.Errorf("unsupported signature algorithm %s", signatureAlgorithm)
			}
			hash = alg.hash
		}
	}
	if hash == 0 {
		return nil, fmt.Errorf("unsupported digest algorithm %s", digestAlgorithm)
	}

	// Per PKCS#7, the digest of the content excludes the tag and length
	contentValue := data.content
	if !contentValue.ReadASN1(&contentValue, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed content")
	}
	if err := checkSignedAttrs(signedAttrs, digest(hash, contentValue)); err != nil {
		return nil, err
	}

	var signer *x509.Certificate
	for _, cert := range data.certs {
		if bytes.Equal(cert.RawIssuer, issuer) && cert.SerialNumber.Cmp(&serial) == 0 {
			signer = cert
			break
		}
	}
	if signer == nil {
		return nil, fmt.Errorf("certificate of signer not found")
	}
	publicKey, isRSA := signer.PublicKey.(*rsa.PublicKey)
	if !isRSA {
		return nil, fmt.Errorf("certificate of signer has a %T instead of an RSA key", signer.PublicKey)
	}

	// The signature is over the DER encoding of the signed attributes, but
	// with a SET tag instead of the implicit [0] tag that's in the signer info.
	signedBytes := bytes.Clone(signedAttrs)
	signedBytes[0] = byte(cryptobyte_asn1.SET)
	if err := rsa.VerifyPKCS1v15(publicKey, hash, digest(hash, signedBytes), signature); err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}
	return signer, nil
}

func digest(hash crypto.Hash, data []byte) []byte {
	h := hash.New()
	h.Write(data)
	return h.Sum(nil)
}

func readAlgorithmIdentifier(s *cryptobyte.String) (asn1.ObjectIdentifier, error) {
	var sequence cryptobyte.String
	if !s.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) {
		return nil, fmt.Errorf("malformed SEQUENCE")
	}
	var algorithm asn1.ObjectIdentifier
	if !sequence.ReadASN1ObjectIdentifier(&algorithm) {
		return nil, fmt.Errorf("malformed OBJECT IDENTIFIER")
	}
	return algorithm, nil
}

// checkSignedAttrs checks that the signed attributes say that the content
// is a CTL with the given digest.
func checkSignedAttrs(signedAttrs cryptobyte.String, contentDigest []byte) error {
	var attributes cryptobyte.String
	if !signedAttrs.ReadASN1(&attributes, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return fmt.Errorf("malformed signed attributes")
	}
	var hasContentType, hasMessageDigest bool
	for !attributes.Empty() {
		var attribute, values cryptobyte.String
		var id asn1.ObjectIdentifier
		if !attributes.ReadASN1(&attribute, cryptobyte_asn1.SEQUENCE) {
			return fmt.Errorf("malformed signed attribute SEQUENCE")
		}
		if !attribute.ReadASN1ObjectIdentifier(&id) {
			return fmt.Errorf("malformed signed attribute OBJECT IDENTIFIER")
		}
		if !attribute.ReadASN1(&values, cryptobyte_asn1.SET) {
			return fmt.Errorf("malformed signed attribute %s values SET", id)
		}
		switch {
		case id.Equal(oidContentType):
			var contentType asn1.ObjectIdentifier
			if hasContentType {
				return fmt.Errorf("more than one content type attribute")
			}
			if !values.ReadASN1ObjectIdentifier(&contentType) || !values.Empty() {
				return fmt.Errorf("malformed content type attribute")
			}
			if !contentType.Equal(oidCTL) {
				return fmt.Errorf("content type attribute is %s instead of CTL", contentType)
			}
			hasContentType = true
		case id.Equal(oidMessageDigest):
			var messageDigest cryptobyte.String
			if hasMessageDigest {
				return fmt.Errorf("more than one message digest attribute")
			}
			if !values.ReadASN1(&messageDigest, cryptobyte_asn1.OCTET_STRING) || !values.Empty() {
				return fmt.Errorf("malformed message digest attribute")
			}
			if !bytes.Equal(messageDigest, contentDigest) {
				return fmt.Errorf("message digest attribute does not match content")
			}
			hasMessageDigest = true
		}
	}
	if !hasContentType {
		return fmt.Errorf("missing content type attribute")
	}
	if !hasMessageDigest {
		return fmt.Errorf("missing message digest attribute")
	}
	return nil
}

// verifySigner checks that signer chains to one of the roots through
// certificates which were all valid at the given time and are all
// authorized to sign root lists.
func verifySigner(signer *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, at time.Time) error {
	if signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("key usage does not permit digital signatures")
	}
	intermediatePool := x509.NewCertPool()
	for _, cert := range intermediates {
		intermediatePool.AddCert(cert)
	}
	chains, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediatePool,
		CurrentTime:   at,
		// crypto/x509 can only check standard EKUs, so check the EKU below instead
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if chainCanSignRootList(chain) {
			return nil
		}
	}
	return fmt.Errorf("certificate chain is not authorized to sign root lists")
}

func chainCanSignRootList(chain []*x509.Certificate) bool {
	// The signer must have the EKU.  A CA must have it if it has any EKUs
	// at all.  The root, at the end of the chain, is not constrained.
	for i, cert := range chain[:len(chain)-1] {
		hasEKUs := len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0
		if i > 0 && !hasEKUs {
			continue
		}
		if !containsOID(cert.UnknownExtKeyUsage, oidRootListSigner) {
			return false
		}
	}
	return true
}

// verifyArchivedSigner is like verifySigner, with two differences to
// accommodate old versions of authroot.stl.
//
// First, it accepts certificates signed using SHA-1 and MD5, which
// Microsoft's older certificates are, and which crypto/x509 refuses
// to verify.  These algorithms are not collision resistant, so this is
// only suitable for authenticating archived lists which are known to
// have existed when the algorithms were still in use: forging one of
// those requires a second preimage, which remains infeasible.
//
// Second, the certificates in the chain don't have to be valid at the
// given time; they only have to all be valid at some time at or after it.
// This is because Microsoft has sometimes signed a list using a certificate
// which was issued after the list's effective date.
func verifyArchivedSigner(signer *x509.Certificate, intermediates []*x509.Certificate, roots []*x509.Certificate, at time.Time) error {
	if signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("key usage does not permit digital signatures")
	}
	const maxChainLength = 6
	var errs []error
	var build func(chain []*x509.Certificate) bool
	build = func(chain []*x509.Certificate) bool {
		cert := chain[len(chain)-1]
		for _, root := range roots {
			if !bytes.Equal(root.RawSubject, cert.RawIssuer) {
				continue
			}
			if err := checkArchivedCertSignature(cert, root); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkArchivedChain(append(slices.Clip(chain), root), at); err != nil {
				errs = append(errs, err)
				continue
			}
			return true
		}
		if len(chain) == maxChainLength {
			return false
		}
		for _, issuer := range intermediates {
			if !bytes.Equal(issuer.RawSubject, cert.RawIssuer) || slices.Contains(chain, issuer) {
				continue
			}
			if !issuer.BasicConstraintsValid || !issuer.IsCA {
				continue
			}
			if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
				continue
			}
			if err := checkArchivedCertSignature(cert, issuer); err != nil {
				errs = append(errs, err)
				continue
			}
			if build(append(slices.Clip(chain), issuer)) {
				return true
			}
		}
		return false
	}
	if build([]*x509.Certificate{signer}) {
		return nil
	}
	if len(errs) == 0 {
		return fmt.Errorf("certificate signed by unknown authority")
	}
	return errors.Join(errs...)
}

// checkArchivedChain checks the properties of a chain, from signer to
// root, whose signatures have already been verified.
func checkArchivedChain(chain []*x509.Certificate, at time.Time) error {
	if !chainCanSignRootList(chain) {
		return fmt.Errorf("certificate chain is not authorized to sign root lists")
	}
	// The period during which every certificate in the chain was valid
	validFrom, validUntil := chain[0].NotBefore, chain[0].NotAfter
	for _, cert := range chain[1:] {
		if cert.NotBefore.After(validFrom) {
			validFrom = cert.NotBefore
		}
		if cert.NotAfter.Before(validUntil) {
			validUntil = cert.NotAfter
		}
	}
	if validFrom.After(validUntil) {
		return fmt.Errorf("certificates in chain were never valid at the same time")
	}
	if at.After(validUntil) {
		return fmt.Errorf("certificate chain expired at %s, which is before %s", validUntil.Format(time.RFC3339), at.Format(time.RFC3339))
	}
	return nil
}

func checkArchivedCertSignature(cert *x509.Certificate, issuer *x509.Certificate) error {
	var hash crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA:
		hash = crypto.MD5
	case x509.SHA1WithRSA:
		hash = crypto.SHA1
	case x509.SHA256WithRSA:
		hash = crypto.SHA256
	case x509.SHA384WithRSA:
		hash = crypto.SHA384
	case x509.SHA512WithRSA:
		hash = crypto.SHA512
	default:
		return fmt.Errorf("certificate %q has unsupported signature algorithm %s", cert.Subject, cert.SignatureAlgorithm)
	}
	publicKey, isRSA := issuer.PublicKey.(*rsa.PublicKey)
	if !isRSA {
		return fmt.Errorf("certificate %q has a %T instead of an RSA key", issuer.Subject, issuer.PublicKey)
	}
	if err := rsa.VerifyPKCS1v15(publicKey, hash, digest(hash, cert.RawTBSCertificate), cert.Signature); err != nil {
		return fmt.Errorf("certificate %q has an invalid signature from %q: %w", cert.Subject, issuer.Subject, err)
	}
	return nil
}
