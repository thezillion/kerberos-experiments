package pkinit

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Toy PKINIT payload embedded in PA-PK-AS-REQ (PA-DATA type 16).
// This is a simplified profile for experimentation, not full RFC 4556 CMS/DH exchange.
type Request struct {
	CertDER   []byte
	ASReqDER  []byte
	Signature []byte
}

func PreauthHint() ([]byte, error) {
	return asn1.Marshal("toy-pkinit-supported")
}

func BuildRequest(certDER []byte, asReq []byte, signer crypto.Signer) ([]byte, error) {
	sum := sha256.Sum256(append(certDER, asReq...))
	sig, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	req := Request{CertDER: certDER, ASReqDER: asReq, Signature: sig}
	return asn1.Marshal(req)
}

func VerifyRequest(caPath string, paValue []byte, asReq messages.ASReq) error {
	var req Request
	if _, err := asn1.Unmarshal(paValue, &req); err != nil {
		return fmt.Errorf("invalid toy PKINIT blob: %w", err)
	}
	stripped := asReq
	stripped.PAData = stripPA(stripped.PAData, patype.PA_PK_AS_REQ)
	asBytes, err := stripped.Marshal()
	if err != nil {
		return err
	}
	if !bytes.Equal(asBytes, req.ASReqDER) {
		return fmt.Errorf("AS-REQ binding mismatch")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("failed to parse CA")
	}
	cert, err := x509.ParseCertificate(req.CertDER)
	if err != nil {
		return err
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return fmt.Errorf("cert verify: %w", err)
	}
	sum := sha256.Sum256(append(req.CertDER, req.ASReqDER...))
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], req.Signature); err != nil {
			return fmt.Errorf("signature: %w", err)
		}
	default:
		return fmt.Errorf("unsupported public key type")
	}
	return nil
}

func stripPA(pas []types.PAData, t int32) []types.PAData {
	out := make([]types.PAData, 0, len(pas))
	for _, pa := range pas {
		if pa.PADataType != t {
			out = append(out, pa)
		}
	}
	return out
}

func CertSubjectFromPA(paValue []byte) (string, error) {
	var req Request
	if _, err := asn1.Unmarshal(paValue, &req); err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(req.CertDER)
	if err != nil {
		return "", err
	}
	return cert.Subject.String(), nil
}

func LoadCertPEM(path string) ([]byte, *x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, nil, fmt.Errorf("no PEM in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return block.Bytes, cert, nil
}
