// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMS generates keys by name and records every delete. Methods the key
// store does not call are left to the embedded nil interface.
type fakeKMS struct {
	kms.Client
	deleteErr error
	deleted   []string
	getErr    error
	publicDER []byte
}

// GetPublicKey returns the DER-encoded public key, as the KMS does.
func (f *fakeKMS) GetPublicKey(ctx context.Context, keyID string) (*kms.GetPublicKeyResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return &kms.GetPublicKeyResponse{KeyID: keyID, PublicKey: f.publicDER}, nil
}

// GetKey reports that every key exists, as GetSigner's existence check needs.
func (f *fakeKMS) GetKey(ctx context.Context, keyID string) (*kms.KeyInfo, error) {
	return &kms.KeyInfo{KeyID: keyID, Name: keyID}, nil
}

func (f *fakeKMS) GenerateKey(ctx context.Context, req *kms.GenerateKeyRequest) (*kms.GenerateKeyResponse, error) {
	return &kms.GenerateKeyResponse{KeyID: req.Name, Algorithm: req.Algorithm}, nil
}

func (f *fakeKMS) DeleteKey(ctx context.Context, keyID string) error {
	f.deleted = append(f.deleted, keyID)
	return f.deleteErr
}

type fakeSecurity struct {
	quicbaas.SecurityService
	kms *fakeKMS
}

func (f fakeSecurity) KMS() quicbaas.KMSClient { return f.kms }

// fakeKV records every metadata write.
type fakeKV struct {
	quicbaas.KVClient
	putErr  error
	getErr  error
	puts    []*service.PutRequest
	records map[uint64][]byte
	deletes []uint64
}

func (f *fakeKV) Put(ctx context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	f.puts = append(f.puts, req)
	if f.putErr == nil {
		if f.records == nil {
			f.records = map[uint64][]byte{}
		}
		f.records[req.ID] = req.Data
	}
	return nil, f.putErr
}

func (f *fakeKV) Get(ctx context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	data, ok := f.records[req.ID]
	return &service.GetResponse{ID: req.ID, Found: ok, Data: data}, nil
}

func (f *fakeKV) Delete(ctx context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error) {
	f.deletes = append(f.deletes, req.ID)
	_, ok := f.records[req.ID]
	delete(f.records, req.ID)
	return &service.DeleteResponse{Deleted: ok}, nil
}

type fakeKeyStoreClient struct {
	quicbaas.Client
	security fakeSecurity
	kv       *fakeKV
}

func (f fakeKeyStoreClient) Security() quicbaas.SecurityService { return f.security }
func (f fakeKeyStoreClient) KV() quicbaas.KVClient              { return f.kv }

var (
	errTestGet    = errors.New("kms get public key failed")
	errTestPut    = errors.New("kv put failed")
	errTestDelete = errors.New("kms delete failed")
)

// newECDSAKMS returns a fake KMS whose keys have the public half of a fresh
// P-256 key, and that public key.
func newECDSAKMS(t *testing.T) (*fakeKMS, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &fakeKMS{publicDER: publicDER}, &key.PublicKey
}

func newTestKeyStore(t *testing.T, k *fakeKMS, kv *fakeKV) *QuicBaaSKMSKeyStore {
	t.Helper()
	store, err := NewQuicBaaSKMSKeyStore(fakeKeyStoreClient{
		security: fakeSecurity{kms: k},
		kv:       kv,
	})
	require.NoError(t, err)
	return store
}

// newFailingKeyStore returns a key store whose metadata write fails.
func newFailingKeyStore(t *testing.T, deleteErr error) (*QuicBaaSKMSKeyStore, *fakeKMS) {
	t.Helper()
	k, _ := newECDSAKMS(t)
	k.deleteErr = deleteErr
	return newTestKeyStore(t, k, &fakeKV{putErr: errTestPut}), k
}

// generations covers both key-generation paths that clean up after a
// failure: the metadata write fails in each.
func generations(t *testing.T) map[string]func(context.Context, *QuicBaaSKMSKeyStore) error {
	t.Helper()
	return map[string]func(context.Context, *QuicBaaSKMSKeyStore) error{
		"GenerateKSK": func(ctx context.Context, s *QuicBaaSKMSKeyStore) error {
			_, err := s.GenerateKSK(ctx, "tenant", "example.com.", dns.ECDSAP256SHA256)
			return err
		},
		"GenerateZSK": func(ctx context.Context, s *QuicBaaSKMSKeyStore) error {
			_, err := s.GenerateZSK(ctx, "tenant", "example.com.", dns.ECDSAP256SHA256)
			return err
		},
	}
}

func TestQuicBaaSKMSKeyStore_FailedStepDeletesTheKey(t *testing.T) {
	for name, generate := range generations(t) {
		t.Run(name, func(t *testing.T) {
			store, k := newFailingKeyStore(t, nil)

			err := generate(context.Background(), store)

			require.Error(t, err)
			assert.ErrorIs(t, err, errTestPut)
			var cleanup *CleanupError
			assert.False(t, errors.As(err, &cleanup), "a successful delete adds nothing to the error")
			assert.Len(t, k.deleted, 1, "the KMS key the failed generation created is deleted")
		})
	}
}

func TestQuicBaaSKMSKeyStore_FailedDeleteIsReported(t *testing.T) {
	for name, generate := range generations(t) {
		t.Run(name, func(t *testing.T) {
			store, _ := newFailingKeyStore(t, errTestDelete)

			err := generate(context.Background(), store)

			var dnssecErr *DNSSECError
			require.ErrorAs(t, err, &dnssecErr)
			var cleanup *CleanupError
			require.ErrorAs(t, err, &cleanup, "the orphaned KMS key must be reported")
			assert.ErrorIs(t, err, errTestPut, "the original failure is kept")
			assert.ErrorIs(t, err, errTestDelete, "the delete failure is kept")
		})
	}
}

func TestCleanupError(t *testing.T) {
	err := &CleanupError{Err: errTestPut, Cleanup: errTestDelete}
	assert.Equal(t, "kv put failed (cleanup failed: kms delete failed)", err.Error())
	assert.ErrorIs(t, err, errTestPut)
	assert.ErrorIs(t, err, errTestDelete)
}

func TestQuicBaaSKMSKeyStore_GenerateKSKPublishesTheKMSPublicKey(t *testing.T) {
	k, pub := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)

	dnskey, err := store.GenerateKSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pub), dnskey.PublicKey, "the DNSKEY must carry the key the KMS signs with")
	assert.Equal(t, uint16(dns.ZONE|dns.SEP), dnskey.Flags)
	assert.Len(t, kv.puts, 1, "the key metadata is stored")
	assert.Empty(t, k.deleted)
}

func TestQuicBaaSKMSKeyStore_GetDNSKEYReadsBackItsOwnMetadata(t *testing.T) {
	k, _ := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)
	ctx := context.Background()

	generated, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	got, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)

	require.NoError(t, err)
	assert.Equal(t, generated.String(), got.String())
}

// seedForeignMetadata generates tenant "a"'s KSK for example.com., then stores
// its metadata, changed by mutate, under the entity ID of tenant "b"'s KSK for
// example.com., as a hash collision or an ambiguous key ID would leave it.
func seedForeignMetadata(t *testing.T, mutate func(*dnssecKeyMetadata)) (*QuicBaaSKMSKeyStore, *fakeKMS, *fakeKV, uint64) {
	t.Helper()
	k, _ := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)

	_, err := store.GenerateKSK(context.Background(), "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	ownID := keyIDToEntityID(makeKeyID("a", "example.com.", KeyTypeKSK))

	var metadata dnssecKeyMetadata
	require.NoError(t, json.Unmarshal(kv.records[ownID], &metadata))
	mutate(&metadata)
	data, err := json.Marshal(&metadata)
	require.NoError(t, err)

	foreignID := keyIDToEntityID(makeKeyID("b", "example.com.", KeyTypeKSK))
	kv.records = map[uint64][]byte{foreignID: data}
	return store, k, kv, foreignID
}

func TestQuicBaaSKMSKeyStore_GetDNSKEYRefusesAnotherKeysMetadata(t *testing.T) {
	cases := map[string]func(*dnssecKeyMetadata){
		"another tenant": func(m *dnssecKeyMetadata) {},
		"another zone": func(m *dnssecKeyMetadata) {
			m.TenantID = "b"
			m.ZoneName = "other.example."
		},
		"another key type": func(m *dnssecKeyMetadata) {
			m.TenantID = "b"
			m.KeyType = KeyTypeZSK
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			store, _, _, _ := seedForeignMetadata(t, mutate)

			_, err := store.GetDNSKEY(context.Background(), "b", "example.com.", KeyTypeKSK)

			require.ErrorContains(t, err, "belongs to another key")
			assert.True(t, errors.Is(err, ErrKeyMetadataMismatch))
		})
	}
}

func TestQuicBaaSKMSKeyStore_GetSignerReadsBackItsOwnKey(t *testing.T) {
	k, pub := newECDSAKMS(t)
	store := newTestKeyStore(t, k, &fakeKV{})
	ctx := context.Background()

	_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	for _, zone := range []string{"example.com.", "example.com"} {
		t.Run(zone, func(t *testing.T) {
			signer, err := store.GetSigner(ctx, "a", zone, KeyTypeKSK)

			require.NoError(t, err)
			require.NotNil(t, signer)
			got, ok := signer.Public().(*ecdsa.PublicKey)
			require.True(t, ok, "the signer carries an ECDSA public key")
			assert.True(t, got.Equal(pub), "the signer carries the KMS key's public half")
		})
	}
}

func TestQuicBaaSKMSKeyStore_GetSignerRefusesAnotherKeysMetadata(t *testing.T) {
	cases := map[string]struct {
		mutate func(*dnssecKeyMetadata)
		zone   string
	}{
		"another tenant": {mutate: func(m *dnssecKeyMetadata) {}, zone: "example.com."},
		"another zone": {mutate: func(m *dnssecKeyMetadata) {
			m.TenantID = "b"
			m.ZoneName = "other.example."
		}, zone: "example.com."},
		"another key type": {mutate: func(m *dnssecKeyMetadata) {
			m.TenantID = "b"
			m.KeyType = KeyTypeZSK
		}, zone: "example.com."},
		"another tenant, trailing-dot zone": {mutate: func(m *dnssecKeyMetadata) {}, zone: "example.com"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store, _, _, _ := seedForeignMetadata(t, tc.mutate)

			signer, err := store.GetSigner(context.Background(), "b", tc.zone, KeyTypeKSK)

			require.Error(t, err)
			assert.Nil(t, signer, "no signer for another key's metadata")
			assert.True(t, errors.Is(err, ErrKeyMetadataMismatch))
			var de *DNSSECError
			require.True(t, errors.As(err, &de))
			assert.Equal(t, "GetSigner", de.Op)
		})
	}
}

func TestQuicBaaSKMSKeyStore_DeleteKeyKeepsAnotherKeysMetadata(t *testing.T) {
	store, k, kv, foreignID := seedForeignMetadata(t, func(m *dnssecKeyMetadata) {})
	ctx := context.Background()

	require.NoError(t, store.DeleteKey(ctx, "b", "example.com.", KeyTypeKSK))

	assert.Equal(t, []string{makeKeyID("b", "example.com.", KeyTypeKSK)}, k.deleted, "the KMS key is deleted")
	assert.Empty(t, kv.deletes, "another key's metadata is not deleted")
	assert.Contains(t, kv.records, foreignID)

	_, err := store.GenerateKSK(ctx, "c", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	ownID := keyIDToEntityID(makeKeyID("c", "example.com.", KeyTypeKSK))

	require.NoError(t, store.DeleteKey(ctx, "c", "example.com.", KeyTypeKSK))

	assert.Equal(t, []uint64{ownID}, kv.deletes, "a key's own metadata is deleted")
	assert.NotContains(t, kv.records, ownID)
}

func TestQuicBaaSKMSKeyStore_DeleteKeyKeepsMetadataWhenTheReadFails(t *testing.T) {
	ctx := context.Background()
	ownID := keyIDToEntityID(makeKeyID("a", "example.com.", KeyTypeKSK))

	t.Run("get error", func(t *testing.T) {
		k, _ := newECDSAKMS(t)
		kv := &fakeKV{}
		store := newTestKeyStore(t, k, kv)
		_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
		require.NoError(t, err)

		getErr := errors.New("kv get failed")
		kv.getErr = getErr
		err = store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK)

		require.Error(t, err)
		assert.ErrorIs(t, err, getErr)
		assert.Empty(t, k.deleted, "no KMS key is deleted after a failed metadata read")
		assert.Empty(t, kv.deletes, "metadata is not deleted after a failed read")
		assert.Contains(t, kv.records, ownID)
	})

	t.Run("undecodable record", func(t *testing.T) {
		k, _ := newECDSAKMS(t)
		kv := &fakeKV{}
		store := newTestKeyStore(t, k, kv)
		_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
		require.NoError(t, err)

		kv.records[ownID] = []byte("{")
		err = store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK)

		require.Error(t, err)
		assert.Empty(t, k.deleted, "no KMS key is deleted after a failed metadata read")
		assert.Empty(t, kv.deletes, "an undecodable record is not deleted")
		assert.Contains(t, kv.records, ownID)
	})
}

func TestQuicBaaSKMSKeyStore_DeleteKeyWithNoMetadataSucceeds(t *testing.T) {
	k, _ := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)
	ctx := context.Background()

	_, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound)

	require.NoError(t, store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK))
	assert.Empty(t, kv.deletes, "no KV delete when there is no record")
}

func TestQuicBaaSKMSKeyStore_UnavailablePublicKeyDeletesTheKey(t *testing.T) {
	tests := map[string]struct {
		getErr    error
		publicDER []byte
		want      []error
	}{
		"GetPublicKey fails": {getErr: errTestGet, want: []error{ErrKMSKeyNotFound, errTestGet}},
		"empty public key":   {want: []error{ErrKMSKeyNotFound}},
		"unparsable DER":     {publicDER: []byte("not DER")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			k := &fakeKMS{getErr: tc.getErr, publicDER: tc.publicDER}
			kv := &fakeKV{}
			store := newTestKeyStore(t, k, kv)

			_, err := store.GenerateZSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

			var dnssecErr *DNSSECError
			require.ErrorAs(t, err, &dnssecErr)
			for _, want := range tc.want {
				assert.ErrorIs(t, err, want)
			}
			assert.Len(t, k.deleted, 1, "the KMS key without a usable public key is deleted")
			assert.Empty(t, kv.puts, "no metadata is stored for a deleted key")
		})
	}
}

func TestQuicBaaSKMSKeyStore_FailedDNSKEYBuildDeletesTheKey(t *testing.T) {
	k := &fakeKMS{publicDER: dsaPublicKeyDER(t)}
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)

	_, err := store.GenerateKSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

	var dnssecErr *DNSSECError
	require.ErrorAs(t, err, &dnssecErr)
	var unsupported *MessageError
	require.ErrorAs(t, err, &unsupported, "the key parses and fails in buildDNSKEY")
	assert.Len(t, k.deleted, 1, "the KMS key is deleted when its DNSKEY cannot be built")
	assert.Empty(t, kv.puts, "the metadata is written only after the DNSKEY is built")
}

// dsaPublicKeyDER returns a DSA SubjectPublicKeyInfo (RFC 3279 §2.3.2) with
// toy parameters. It parses as a PKIX public key but no DNSKEY carries DSA,
// and building it takes no key generation, so it is also usable under
// GODEBUG=fips140=only, where X25519 is refused.
func dsaPublicKeyDER(t *testing.T) []byte {
	t.Helper()
	params, err := asn1.Marshal(struct{ P, Q, G *big.Int }{big.NewInt(23), big.NewInt(11), big.NewInt(4)})
	require.NoError(t, err)
	y, err := asn1.Marshal(big.NewInt(8))
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}, // id-dsa
			Parameters: asn1.RawValue{FullBytes: params},
		},
		PublicKey: asn1.BitString{Bytes: y, BitLength: 8 * len(y)},
	})
	require.NoError(t, err)
	return der
}
