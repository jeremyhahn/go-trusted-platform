//go:build codec_msgpack

package quic

import (
	"context"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestInvoke_VerifyCertificate_CarriesRootsAndRevocation pins the wire
// contract with pkg/api/quic.CAHandler.handleVerify: the caller's trusted
// roots and revocation flag reach the daemon's CAVerifyRequest.
func TestInvoke_VerifyCertificate_CarriesRootsAndRevocation(t *testing.T) {
	sender := &recordingSender{}
	conn := newConnWithSender(t, sender)

	args := &platformv1.VerifyCertificateRequest{
		CertificatePem:   []byte("-----BEGIN CERTIFICATE-----"),
		VerifyRevocation: true,
		TrustedRoots:     [][]byte{[]byte("root-a"), []byte("root-b")},
	}
	if err := conn.Invoke(context.Background(), "/platform.v1.CAService/VerifyCertificate", args, &platformv1.VerifyCertificateResponse{}); err != nil {
		t.Fatalf("Invoke() unexpected error: %v", err)
	}
	if sender.encOpcode != quicwire.OpCAVerify {
		t.Fatalf("opcode = 0x%02X, want 0x%02X", sender.encOpcode, quicwire.OpCAVerify)
	}
	payload, err := quicwire.EncodePayload(sender.encArgs)
	if err != nil {
		t.Fatalf("EncodePayload: %v", err)
	}
	var got struct {
		CertificatePem string   `codec:"certificate_pem"`
		CheckRevoked   bool     `codec:"check_revoked"`
		TrustedRoots   [][]byte `codec:"trusted_roots"`
	}
	if err := quicwire.DecodePayload(payload, &got); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if got.CertificatePem != string(args.CertificatePem) || !got.CheckRevoked {
		t.Errorf("server request = %+v, want the PEM and check_revoked sent", got)
	}
	if len(got.TrustedRoots) != 2 || string(got.TrustedRoots[0]) != "root-a" || string(got.TrustedRoots[1]) != "root-b" {
		t.Errorf("trusted_roots = %q, want both roots", got.TrustedRoots)
	}
}

func TestEncodeCAVerify_RejectsOtherTypes(t *testing.T) {
	if _, err := encodeCAVerify(&platformv1.SignCSRRequest{}); err == nil {
		t.Fatal("encodeCAVerify accepted a non-verify request")
	}
}
