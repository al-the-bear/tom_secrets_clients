// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Package fakekms is an AWS KMS for tests that answers Decrypt for the
// bundles it sealed, and seals bundles (protocol.md 6.30) as `tsm bundle`
// writes them. Demo keys and values only; never deployed.
package fakekms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// KeyARN is the key the fake seals under.
const KeyARN = "arn:aws:kms:eu-central-1:111122223333:key/demo-bundle"

// KMS is the fake.
type KMS struct {
	Listener net.Listener
	Server   *http.Server
	// Allowed is the access key id it accepts.
	Allowed string

	mu   sync.Mutex
	keys map[string][]byte // wrapped (base64) + binding → data key
	// Decrypts counts the Decrypt calls.
	Decrypts int
}

// Start listens on address (127.0.0.1:0, or 0.0.0.0:0 for a container).
func Start(address string) (*KMS, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	k := &KMS{Listener: l, Allowed: "AKIADEMOFUNCTION0001", keys: map[string][]byte{}}
	k.Server = &http.Server{Handler: k, ReadHeaderTimeout: 10 * time.Second}
	go k.Server.Serve(l)
	return k, nil
}

// Port is its port.
func (k *KMS) Port() int { return k.Listener.Addr().(*net.TCPAddr).Port }

// Close stops it.
func (k *KMS) Close() { k.Server.Close() }

// ServeHTTP answers TrentService.Decrypt.
func (k *KMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		CiphertextBlob    string
		EncryptionContext map[string]string
	}
	_ = json.Unmarshal(body, &req)
	k.mu.Lock()
	defer k.mu.Unlock()
	if r.Header.Get("X-Amz-Target") != "TrentService.Decrypt" ||
		!strings.Contains(r.Header.Get("Authorization"), "Credential="+k.Allowed+"/") {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"__type":"AccessDeniedException"}`)
		return
	}
	k.Decrypts++
	key, ok := k.keys[req.CiphertextBlob+"|"+req.EncryptionContext["tom-data-key"]]
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"__type":"InvalidCiphertextException"}`)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"Plaintext": base64.StdEncoding.EncodeToString(key)})
}

// BundleValue is one value to seal.
type BundleValue struct {
	Ref, Value, Version string
}

// Seal writes a bundle of values for subject, created now and expiring at
// expires, its data key kept by the fake for its binding.
func (k *KMS) Seal(values []BundleValue, subject string, now, expires time.Time) []byte {
	id := make([]byte, 16)
	nonce := make([]byte, 12)
	dataKey := make([]byte, 32)
	wrapped := make([]byte, 64)
	for _, b := range [][]byte{id, nonce, dataKey, wrapped} {
		_, _ = rand.Read(b)
	}
	idText := base64.RawURLEncoding.EncodeToString(id)
	wrappedText := base64.StdEncoding.EncodeToString(wrapped)
	k.mu.Lock()
	k.keys[wrappedText+"|tsm-bundle:"+idText] = dataKey
	k.mu.Unlock()
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	// Canonical: members sorted, no whitespace; the values need no escaping
	// json.Marshal would write differently.
	line := `{"created":` + q(stamp(now)) + `,"expires":` + q(stamp(expires)) +
		`,"format":"tsm-bundle","id":` + q(idText) + `,"kms":{"key":` + q(KeyARN) +
		`,"provider":"aws"},"nonce":` + q(base64.StdEncoding.EncodeToString(nonce)) +
		`,"version":1,"wrappedKey":` + q(wrappedText) + "}\n"
	var items []string
	for _, v := range values {
		items = append(items, `{"ref":`+q(v.Ref)+`,"value":`+q(v.Value)+`,"version":`+q(v.Version)+`}`)
	}
	plain := `{"created":` + q(stamp(now)) + `,"subject":` + q(subject) + `,"values":[` + strings.Join(items, ",") + `]}`
	block, _ := aes.NewCipher(dataKey)
	gcm, _ := cipher.NewGCM(block)
	return append([]byte(line), gcm.Seal(nil, nonce, []byte(plain), []byte(line))...)
}
