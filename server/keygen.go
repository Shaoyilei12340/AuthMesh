//go:build keygen
// +build keygen

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"
)

// This script generates Ed25519 key pairs for use with AuthMesh.
// For the server: server_signing_seed
// For the client: private_key
// The public key must be manually shared/pinned.

func generateKey(label string) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		log.Fatalf("failed to generate %s key: %v", label, err)
	}

	// Ed25519 private key in Go's crypto/ed25519 is 64 bytes (32B seed + 32B pub).
	// Most libs (and our config) expect the 32-byte seed.
	seed := priv.Seed()

	fmt.Printf("=== %s ===\n", label)
	fmt.Printf("Private Key (Seed Hex): %s\n", hex.EncodeToString(seed))
	fmt.Printf("Public Key (Hex):      %s\n", hex.EncodeToString(pub))
	fmt.Println()
}

func main() {
	fmt.Println("AuthMesh Key Generation Tool")
	fmt.Println("--------------------------")
	generateKey("SERVER")
	generateKey("CLIENT (Example)")
}
