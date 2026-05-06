package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func randomBytes(size int) ([]byte, error) {
	// Use the OS entropy source for nonces and challenges; never use math/rand here.
	// 这里使用操作系统的熵源生成随机字节，切勿使用 math/rand（非密码学安全）。
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func loadEd25519PrivateKey(seedHex string) (ed25519.PrivateKey, error) {
	seedHex = strings.TrimSpace(seedHex)
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, fmt.Errorf("decode private key seed: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key seed must be %d bytes", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadEd25519PublicKey(publicKeyHex string) (ed25519.PublicKey, error) {
	publicKeyHex = strings.TrimSpace(publicKeyHex)
	publicKey, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(publicKey), nil
}

func generateEphemeralKeyPair() (*ecdh.PrivateKey, []byte, error) {
	curve := ecdh.X25519()
	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return privateKey, privateKey.PublicKey().Bytes(), nil
}

func computeSharedSecret(privateKey *ecdh.PrivateKey, peerPublicKey []byte) ([]byte, error) {
	curve := ecdh.X25519()
	publicKey, err := curve.NewPublicKey(peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse peer public key: %w", err)
	}
	secret, err := privateKey.ECDH(publicKey)
	if err != nil {
		return nil, fmt.Errorf("compute shared secret: %w", err)
	}
	return secret, nil
}

func serverChallengeTranscript(challenge, serverPublicKey []byte) []byte {
	var transcript []byte
	transcript = append(transcript, []byte("SG-Server-Challenge-v2")...)
	transcript = append(transcript, challenge...)
	transcript = append(transcript, serverPublicKey...)
	return transcript
}

func handshakeTranscript(challenge, serverPublicKey, clientPublicKey []byte, identity string) []byte {
	var transcript []byte
	transcript = append(transcript, []byte("SG-Handshake-v2")...)
	transcript = append(transcript, challenge...)
	transcript = append(transcript, serverPublicKey...)
	transcript = append(transcript, clientPublicKey...)
	var identityLen [2]byte
	binary.BigEndian.PutUint16(identityLen[:], uint16(len(identity)))
	transcript = append(transcript, identityLen[:]...)
	transcript = append(transcript, identity...)
	return transcript
}

func signServerChallenge(privateKey ed25519.PrivateKey, challenge, serverPublicKey []byte) []byte {
	return ed25519.Sign(privateKey, serverChallengeTranscript(challenge, serverPublicKey))
}

func verifyServerChallenge(publicKey ed25519.PublicKey, challenge, serverPublicKey, signature []byte) bool {
	return ed25519.Verify(publicKey, serverChallengeTranscript(challenge, serverPublicKey), signature)
}

func signClientAuth(privateKey ed25519.PrivateKey, challenge, serverPublicKey, clientPublicKey []byte, identity string) []byte {
	return ed25519.Sign(privateKey, handshakeTranscript(challenge, serverPublicKey, clientPublicKey, identity))
}

func verifyClientAuth(publicKey ed25519.PublicKey, challenge, serverPublicKey, clientPublicKey []byte, identity string, signature []byte) bool {
	return ed25519.Verify(publicKey, handshakeTranscript(challenge, serverPublicKey, clientPublicKey, identity), signature)
}

func deriveSessionKey(sharedSecret []byte, challenge, serverPublicKey, clientPublicKey []byte, identity string) ([]byte, error) {
	info := handshakeTranscript(challenge, serverPublicKey, clientPublicKey, identity)
	reader := hkdf.New(sha256.New, sharedSecret, challenge, info)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive session key: %w", err)
	}
	return key, nil
}

func encryptMessage(key []byte, msgType byte, payload []byte) ([]byte, error) {
	// AEAD encrypts and authenticates the plaintext in one step.
	// AEAD 算法在加密的同时提供消息认证（防止篡改）。
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	// Each message gets a fresh random nonce; reusing a nonce would break security.
	// 每条消息使用新的随机 nonce；重复使用 nonce 会破坏安全性。
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Keep the message type inside the encrypted plaintext so only the receiver can inspect it.
	// 将消息类型放入明文并一起加密，只有接收方能看到消息类型。
	plain := append([]byte{msgType}, payload...)
	ciphertext := aead.Seal(nil, nonce, plain, nil)
	packet := make([]byte, 0, len(nonce)+len(ciphertext))
	packet = append(packet, nonce...)
	packet = append(packet, ciphertext...)
	return packet, nil
}

func decryptMessage(key []byte, packet []byte) (byte, []byte, error) {
	if len(packet) < chacha20poly1305.NonceSize+chacha20poly1305.Overhead+1 {
		return 0, nil, fmt.Errorf("packet too short")
	}

	// The packet layout is nonce || ciphertext, matching `encryptMessage`.
	// 包结构为 nonce || ciphertext，和 `encryptMessage` 中的顺序一致。
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return 0, nil, err
	}

	nonce := packet[:chacha20poly1305.NonceSize]
	ciphertext := packet[chacha20poly1305.NonceSize:]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return 0, nil, err
	}
	if len(plain) == 0 {
		return 0, nil, fmt.Errorf("empty plaintext")
	}
	return plain[0], plain[1:], nil
}

func writeEncryptedMessage(w io.Writer, key []byte, msgType byte, payload []byte) error {
	packet, err := encryptMessage(key, msgType, payload)
	if err != nil {
		return err
	}
	return writeFrame(w, packet)
}
