package main

import (
	"fmt"
	"log"
	"net"
	"crypto/ed25519"
	"sync"
)

// chatHub maintains active authenticated clients for chat broadcasting.
type chatClient struct {
	identity   string
	sessionKey []byte
	send       chan []byte // plaintext messages to send (server will encrypt per-client)
	closeOnce  sync.Once
}

type chatHub struct {
	mu      sync.RWMutex
	clients map[string]*chatClient
}

func newChatHub() *chatHub {
	return &chatHub{clients: make(map[string]*chatClient)}
}

func (h *chatHub) register(c *chatClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.clients[c.identity]; ok {
		existing.closeOnce.Do(func() { close(existing.send) })
	}
	h.clients[c.identity] = c
}

func (h *chatHub) unregister(identity string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c, ok := h.clients[identity]; ok {
		c.closeOnce.Do(func() { close(c.send) })
		delete(h.clients, identity)
	}
}

// broadcast sends plaintext message to all clients except the sender. Delivery is best-effort.
func (h *chatHub) broadcast(sender string, msg []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for id, c := range h.clients {
		if id == sender {
			continue
		}
		select {
		case c.send <- msg:
			// queued
		default:
			// channel full - drop message (best-effort)
		}
	}
}

var hub = newChatHub()

func main() {
	cfg, err := loadConfig("config.txt")
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("listen on %s: %v", cfg.ListenAddr, err)
	}
	defer ln.Close()

	log.Printf("SG server listening on %s", cfg.ListenAddr)

	for {
		// Accept connections forever; each client gets its own goroutine.
		// 不断接受连接，每个客户端使用单独的 goroutine 处理。
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}

		go func(c net.Conn) {
			defer c.Close()
			if err := handleConnection(c, cfg); err != nil {
				log.Printf("connection %s: %v", c.RemoteAddr(), err)
			}
		}(conn)
	}
}

func handleConnection(conn net.Conn, cfg *Config) error {
	challenge, err := randomBytes(challengeNonceSize)
	if err != nil {
		return err
	}
	serverSigningKey, err := loadEd25519PrivateKey(cfg.ServerSigningSeed)
	if err != nil {
		return err
	}
	serverSigningPublicKey := serverSigningKey.Public().(ed25519.PublicKey)
	serverEphemeralPrivateKey, serverEphemeralPublicKey, err := generateEphemeralKeyPair()
	if err != nil {
		return err
	}
	challengeSignature := signServerChallenge(serverSigningKey, challenge, serverEphemeralPublicKey)

	if err := writeChallenge(conn, challenge, serverEphemeralPublicKey, challengeSignature); err != nil {
		return err
	}

	identity, clientEphemeralPublicKey, clientSignature, err := readAuthRequest(conn)
	if err != nil {
		return err
	}

	var matchedUser *User
	for i := range cfg.Users {
		candidate := &cfg.Users[i]
		if identity != candidate.Identity {
			continue
		}
		candidatePublicKey, err := loadEd25519PublicKey(candidate.PublicKey)
		if err != nil {
			return err
		}
		if !verifyClientAuth(candidatePublicKey, challenge, serverEphemeralPublicKey, clientEphemeralPublicKey, identity, clientSignature) {
			return fmt.Errorf("authentication failed")
		}

		matchedUser = candidate
		break
	}

	if matchedUser == nil {
		return fmt.Errorf("authentication failed")
	}
	if !verifyServerChallenge(serverSigningPublicKey, challenge, serverEphemeralPublicKey, challengeSignature) {
		return fmt.Errorf("server self-check failed")
	}

	sharedSecret, err := computeSharedSecret(serverEphemeralPrivateKey, clientEphemeralPublicKey)
	if err != nil {
		return err
	}
	sessionKey, err := deriveSessionKey(sharedSecret, challenge, serverEphemeralPublicKey, clientEphemeralPublicKey, identity)
	if err != nil {
		return err
	}

	welcome := []byte(cfg.ReservedInfo)
	if err := writeEncryptedMessage(conn, sessionKey, msgTypeResponse, welcome); err != nil {
		return err
	}

	for {
		packet, err := readFrame(conn)
		if err != nil {
			return err
		}

		msgType, payload, err := decryptMessage(sessionKey, packet)
		if err != nil {
			if writeEncryptedMessage(conn, sessionKey, msgTypeError, []byte("invalid packet")); err != nil {
				return err
			}
			continue
		}

		if msgType != msgTypeCommand {
			if err := writeEncryptedMessage(conn, sessionKey, msgTypeError, []byte("unexpected message type")); err != nil {
				return err
			}
			continue
		}

		// The payload is plain text command input after decryption.
		// 解密后的负载是明文命令字符串。
		command := string(payload)
		var responseType byte = msgTypeResponse
		var response []byte

		switch command {
		case "get":
			response = []byte(cfg.Subscription)
		case "help":
			response = []byte("commands: get, help, chat, exit, quit")

		// Enter chat mode: register this connection into hub and forward plaintext messages
		case "chat":
			// create chat client entry and writer goroutine
			client := &chatClient{
				identity:   matchedUser.Identity,
				sessionKey: sessionKey,
				send:       make(chan []byte, 16),
			}
			hub.register(client)
			go func(c *chatClient, conn net.Conn) {
				defer hub.unregister(c.identity)
				// writer: encrypt plaintext and send to conn
				for p := range c.send {
					// Try to write; if error, stop writer for this client
					if err := writeEncryptedMessage(conn, c.sessionKey, msgTypeResponse, p); err != nil {
						return
					}
				}
			}(client, conn)
			// Notify entrant before switching into chat loop
			if err := writeEncryptedMessage(conn, sessionKey, msgTypeResponse, []byte("entered chat mode, type /leave to exit")); err != nil {
				hub.unregister(client.identity)
				return err
			}

			// Chat receive loop: decrypted payloads are chat lines until /leave
			for {
				packet, err := readFrame(conn)
				if err != nil {
					// connection closed or network error - unregister and return
					hub.unregister(client.identity)
					return err
				}
				mtype, data, err := decryptMessage(sessionKey, packet)
				if err != nil || mtype != msgTypeCommand {
					// ignore malformed messages
					continue
				}
				line := string(data)
				if line == "/leave" || line == "leave" {
					// exit chat mode
					hub.unregister(client.identity)
					break
				}
				// broadcast message to others
				msg := []byte(client.identity + ": " + line)
				hub.broadcast(client.identity, msg)
			}
			// after leaving chat mode, continue command loop
			continue
		case "exit", "quit":
			response = []byte("bye")
			if err := writeEncryptedMessage(conn, sessionKey, responseType, response); err != nil {
				return err
			}
			return nil
		default:
			responseType = msgTypeError
			response = []byte("unknown command")
		}

		if err := writeEncryptedMessage(conn, sessionKey, responseType, response); err != nil {
			return err
		}
	}
}
