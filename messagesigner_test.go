package messagesigner

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/go-jose/go-jose/v4/testutils/require"
)

func TestRandRSA(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	stringToSign := "foo"

	b := []byte(stringToSign)

	r, err := NewMessageSigner(&MessageSignerConfig{
		Signer: privateKey,
	})
	require.NoError(t, err)

	h := sha256.New()
	h.Write(b)
	digest := h.Sum(nil)

	s, err := r.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)

	rsaPubKey, ok := r.Public().(*rsa.PublicKey)
	require.Equal(t, ok, true)

	err = rsa.VerifyPKCS1v15(rsaPubKey, crypto.SHA256, digest, s)
	require.NoError(t, err)

	sr, err := r.SignMessage(rand.Reader, b, crypto.SHA256)
	require.NoError(t, err)

	err = rsa.VerifyPKCS1v15(rsaPubKey, crypto.SHA256, digest, sr)
	require.NoError(t, err)
}

func TestRandRSAPSS(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	stringToSign := "foo"

	b := []byte(stringToSign)

	r, err := NewMessageSigner(&MessageSignerConfig{
		Signer: privateKey,
	})
	require.NoError(t, err)

	h := sha256.New()
	h.Write(b)
	digest := h.Sum(nil)

	opts := &rsa.PSSOptions{
		Hash:       crypto.SHA256,
		SaltLength: rsa.PSSSaltLengthAuto,
	}

	s, err := r.Sign(rand.Reader, digest, opts)
	require.NoError(t, err)

	rsaPubKey, ok := r.Public().(*rsa.PublicKey)
	require.Equal(t, ok, true)

	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, digest, s, opts)
	require.NoError(t, err)

	sr, err := r.SignMessage(rand.Reader, b, opts)
	require.NoError(t, err)

	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, digest, sr, opts)
	require.NoError(t, err)
}

func TestRandECC(t *testing.T) {
	eccprivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	eccr, err := NewMessageSigner(&MessageSignerConfig{
		Signer: eccprivateKey,
	})
	require.NoError(t, err)

	stringToSign := "foo"

	b := []byte(stringToSign)

	h := sha256.New()
	h.Write(b)
	digest := h.Sum(nil)

	eccs, err := eccr.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)

	eccPubKey, ok := eccr.Public().(*ecdsa.PublicKey)
	require.Equal(t, ok, true)

	ok = ecdsa.VerifyASN1(eccPubKey, digest, eccs)
	require.Equal(t, ok, true)

	eccsm, err := eccr.SignMessage(rand.Reader, b, crypto.SHA256)
	require.NoError(t, err)

	ok = ecdsa.VerifyASN1(eccPubKey, digest, eccsm)
	require.Equal(t, ok, true)
}
