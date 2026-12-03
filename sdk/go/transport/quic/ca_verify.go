package quic

import (
	"fmt"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// caVerifyWire is the daemon's CAVerifyRequest (pkg/api/quic/ca_handlers.go),
// which this module cannot import. Its field names differ from the pb
// request's (check_revoked against verify_revocation), so pairing by name
// alone would drop the revocation flag.
type caVerifyWire struct {
	CertificatePem string   `codec:"certificate_pem"`
	CertificateDer []byte   `codec:"certificate_der"`
	CheckRevoked   bool     `codec:"check_revoked"`
	TrustedRoots   [][]byte `codec:"trusted_roots,omitempty"`
}

// encodeCAVerify maps a VerifyCertificateRequest onto the daemon's wire
// request, carrying the caller's trusted roots and revocation flag as gRPC
// and REST do.
func encodeCAVerify(args interface{}) (interface{}, error) {
	req, ok := args.(*platformv1.VerifyCertificateRequest)
	if !ok || req == nil {
		return nil, fmt.Errorf("VerifyCertificate: request is %T, want *VerifyCertificateRequest", args)
	}
	return &caVerifyWire{
		CertificatePem: string(req.GetCertificatePem()),
		CertificateDer: req.GetCertificateDer(),
		CheckRevoked:   req.GetVerifyRevocation(),
		TrustedRoots:   req.GetTrustedRoots(),
	}, nil
}

func init() {
	methodRequestEncoders["/platform.v1.CAService/VerifyCertificate"] = encodeCAVerify
}
