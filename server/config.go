package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type Config struct {
	ListenAddr        string
	Subscription      string
	ReservedInfo      string
	ServerSigningSeed string
	Users             []User
}

type User struct {
	Identity  string
	PublicKey string
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if value, ok := strings.CutPrefix(line, "listen_addr="); ok {
			cfg.ListenAddr = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(line, "subscription="); ok {
			cfg.Subscription = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(line, "reserved_info="); ok {
			cfg.ReservedInfo = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(line, "server_signing_seed="); ok {
			cfg.ServerSigningSeed = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(line, "user="); ok {
			identity, publicKey, found := strings.Cut(value, ":")
			if !found {
				return nil, fmt.Errorf("invalid user line: %q", line)
			}
			cfg.Users = append(cfg.Users, User{
				Identity:  strings.TrimSpace(identity),
				PublicKey: strings.TrimSpace(publicKey),
			})
			continue
		}

		return nil, fmt.Errorf("unknown config line: %q", line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan config: %w", err)
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":9991"
	}

	if cfg.Subscription == "" {
		cfg.Subscription = "subscription://replace-me"
	}

	if cfg.ReservedInfo == "" {
		cfg.ReservedInfo = "Welcome to SG-Sub System. Authorized."
	}

	if cfg.ServerSigningSeed == "" {
		return nil, fmt.Errorf("config must contain server_signing_seed=")
	}

	if len(cfg.Users) == 0 {
		return nil, fmt.Errorf("config contains no users")
	}

	return &cfg, nil
}
