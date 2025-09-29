package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/salrashid123/messagesigner"
)

const ()

var ()

func main() {

	flag.Parse()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Println("Error generating private key:", err)
		os.Exit(1)
	}

	stringToSign := "foo"

	b := []byte(stringToSign)

	r, err := messagesigner.NewMessageSigner(&messagesigner.MessageSignerConfig{
		Signer: privateKey,
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	h := sha256.New()
	h.Write(b)
	digest := h.Sum(nil)

	fmt.Println("RSASSA")

	s, err := r.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using Sign(): %s\n", base64.StdEncoding.EncodeToString(s))

	rsaPubKey, ok := r.Public().(*rsa.PublicKey)
	if !ok {
		fmt.Println(err)
		os.Exit(1)
	}

	err = rsa.VerifyPKCS1v15(rsaPubKey, crypto.SHA256, digest, s)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	sr, err := r.SignMessage(rand.Reader, b, crypto.SHA256)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using MessageSigner: %s\n", base64.StdEncoding.EncodeToString(sr))

	err = rsa.VerifyPKCS1v15(rsaPubKey, crypto.SHA256, digest, sr)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	fmt.Println("===============================================================")

	fmt.Println("RSA-PSS")
	opts := &rsa.PSSOptions{
		Hash:       crypto.SHA256,
		SaltLength: rsa.PSSSaltLengthAuto,
	}
	spss, err := r.Sign(rand.Reader, digest, opts)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using Sign(): %s\n", base64.StdEncoding.EncodeToString(spss))

	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, digest, spss, opts)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	srpss, err := r.SignMessage(rand.Reader, b, opts)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using MessageSigner: %s\n", base64.StdEncoding.EncodeToString(srpss))
	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, digest, srpss, opts)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	fmt.Println("===============================================================")
	fmt.Println("ECC")

	eccprivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate private key: %v", err)
	}

	eccr, err := messagesigner.NewMessageSigner(&messagesigner.MessageSignerConfig{
		Signer: eccprivateKey,
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	eccs, err := eccr.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using Sign(): %s\n", base64.StdEncoding.EncodeToString(s))

	eccPubKey, ok := eccr.Public().(*ecdsa.PublicKey)
	if !ok {
		fmt.Println(err)
		os.Exit(1)
	}

	ok = ecdsa.VerifyASN1(eccPubKey, digest, eccs)
	if !ok {
		log.Println("ecc signature not verified)")
	}

	eccsm, err := eccr.SignMessage(rand.Reader, b, crypto.SHA256)
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	fmt.Printf("using MessageSigner: %s\n", base64.StdEncoding.EncodeToString(eccsm))
	ok = ecdsa.VerifyASN1(eccPubKey, digest, eccsm)
	if !ok {
		log.Println("ecc signature not verified)")
	}

}
