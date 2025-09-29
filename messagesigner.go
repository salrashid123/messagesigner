package messagesigner

import (
	"crypto"
	"fmt"
	"io"
)

type MessageSignerConfig struct {
	Signer crypto.Signer
}

type messageSignerWrapper struct {
	_      crypto.MessageSigner
	signer crypto.Signer
}

func NewMessageSigner(conf *MessageSignerConfig) (crypto.MessageSigner, error) {
	return messageSignerWrapper{
		signer: conf.Signer,
	}, nil
}

func (t messageSignerWrapper) Public() crypto.PublicKey {
	return t.signer.Public()
}

func (t messageSignerWrapper) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return t.signer.Sign(rand, digest, opts)
}

func (t messageSignerWrapper) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	sigHash := opts.HashFunc()

	if !sigHash.Available() {
		return nil, fmt.Errorf("messagesignerwrapper: hash function [%s] not available", sigHash.String())
	}
	hsh := sigHash.New()
	hsh.Write(msg)
	digest := hsh.Sum(nil)
	return t.signer.Sign(rand, digest, opts)
}
