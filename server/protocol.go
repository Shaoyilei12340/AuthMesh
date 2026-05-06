package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	challengeType            byte = 0x01
	authType                 byte = 0x02
	msgTypeResponse          byte = 0x02
	msgTypeCommand           byte = 0x03
	msgTypeError             byte = 0x04
	challengeNonceSize              = 32
	x25519PublicKeySize             = 32
	ed25519SignatureSize            = 64
)

func writeChallenge(w io.Writer, challenge, serverPublicKey, signature []byte) error {
	if len(challenge) != challengeNonceSize {
		return fmt.Errorf("challenge must be %d bytes", challengeNonceSize)
	}
	if len(serverPublicKey) != x25519PublicKeySize {
		return fmt.Errorf("server public key must be %d bytes", x25519PublicKeySize)
	}
	if len(signature) != ed25519SignatureSize {
		return fmt.Errorf("signature must be %d bytes", ed25519SignatureSize)
	}

	var payload bytes.Buffer
	payload.WriteByte(challengeType)
	payload.Write(challenge)
	payload.Write(serverPublicKey)
	var sigLen [2]byte
	binary.BigEndian.PutUint16(sigLen[:], uint16(len(signature)))
	payload.Write(sigLen[:])
	payload.Write(signature)
	return writeFrame(w, payload.Bytes())
}

func readChallenge(r io.Reader) ([]byte, []byte, []byte, error) {
	payload, err := readFrame(r)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(payload) != 1+challengeNonceSize+x25519PublicKeySize+2+ed25519SignatureSize {
		return nil, nil, nil, fmt.Errorf("invalid challenge packet length")
	}
	if payload[0] != challengeType {
		return nil, nil, nil, fmt.Errorf("unexpected challenge packet type")
	}
	challenge := make([]byte, challengeNonceSize)
	copy(challenge, payload[1:1+challengeNonceSize])
	serverPublicKey := make([]byte, x25519PublicKeySize)
	copy(serverPublicKey, payload[1+challengeNonceSize:1+challengeNonceSize+x25519PublicKeySize])
	sigLen := binary.BigEndian.Uint16(payload[1+challengeNonceSize+x25519PublicKeySize : 1+challengeNonceSize+x25519PublicKeySize+2])
	if int(sigLen) != ed25519SignatureSize {
		return nil, nil, nil, fmt.Errorf("invalid challenge signature length")
	}
	signature := make([]byte, ed25519SignatureSize)
	copy(signature, payload[len(payload)-ed25519SignatureSize:])
	return challenge, serverPublicKey, signature, nil

}

func writeAuthRequest(w io.Writer, identity string, clientPublicKey, signature []byte) error {
	if len(clientPublicKey) != x25519PublicKeySize {
		return fmt.Errorf("client public key must be %d bytes", x25519PublicKeySize)
	}
	if len(signature) != ed25519SignatureSize {
		return fmt.Errorf("signature must be %d bytes", ed25519SignatureSize)
	}
	identityBytes := []byte(identity)
	if len(identityBytes) > int(^uint16(0)) {
		return fmt.Errorf("identity too long")
	}

	var payload bytes.Buffer
	payload.WriteByte(authType)
	var identityLen [2]byte
	binary.BigEndian.PutUint16(identityLen[:], uint16(len(identityBytes)))
	payload.Write(identityLen[:])
	payload.Write(identityBytes)
	payload.Write(clientPublicKey)
	var sigLen [2]byte
	binary.BigEndian.PutUint16(sigLen[:], uint16(len(signature)))
	payload.Write(sigLen[:])
	payload.Write(signature)
	return writeFrame(w, payload.Bytes())
}

func readAuthRequest(r io.Reader) (string, []byte, []byte, error) {
	payload, err := readFrame(r)
	if err != nil {
		return "", nil, nil, err
	}
	if len(payload) < 1+2+x25519PublicKeySize+2+ed25519SignatureSize {
		return "", nil, nil, fmt.Errorf("invalid auth packet length")
	}
	if payload[0] != authType {
		return "", nil, nil, fmt.Errorf("unexpected auth packet type")
	}
	identityLen := binary.BigEndian.Uint16(payload[1:3])
	expectedLen := 1 + 2 + int(identityLen) + x25519PublicKeySize + 2 + ed25519SignatureSize
	if len(payload) != expectedLen {
		return "", nil, nil, fmt.Errorf("invalid auth identity length")
	}
	identityStart := 3
	identityEnd := identityStart + int(identityLen)
	identity := string(payload[identityStart:identityEnd])
	clientPublicKey := make([]byte, x25519PublicKeySize)
	copy(clientPublicKey, payload[identityEnd:identityEnd+x25519PublicKeySize])
	sigLenStart := identityEnd + x25519PublicKeySize
	sigLen := binary.BigEndian.Uint16(payload[sigLenStart : sigLenStart+2])
	if int(sigLen) != ed25519SignatureSize {
		return "", nil, nil, fmt.Errorf("invalid auth signature length")
	}
	signature := make([]byte, ed25519SignatureSize)
	copy(signature, payload[len(payload)-ed25519SignatureSize:])
	return identity, clientPublicKey, signature, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > int(^uint32(0)) {
		return fmt.Errorf("payload too large")
	}

	// Big-endian length makes the byte order explicit and language-neutral.
	// 使用大端长度可以明确字节序，便于不同语言/平台互操作。
	var lengthBuf [4]byte
	binary.BigEndian.PutUint32(lengthBuf[:], uint32(len(payload)))

	if _, err := w.Write(lengthBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	// `io.ReadFull` blocks until the exact number of bytes arrives or returns an error.
	// `io.ReadFull` 会阻塞直到读取到指定字节数或返回错误。
	var lengthBuf [4]byte
	if _, err := io.ReadFull(r, lengthBuf[:]); err != nil {
		return nil, err
	}

	length := binary.BigEndian.Uint32(lengthBuf[:])
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}
