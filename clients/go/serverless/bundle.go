// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"time"
)

// BundleFormat is the format a bundle's header names.
const BundleFormat = "tsm-bundle"

const maxBundleHeader = 4096

var bundleTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// BundleHeader is a bundle's header as read (protocol.md 6.30).
type BundleHeader struct {
	ID          string
	Provider    string // aws, gcp, azure
	Key         string // the KMS key at the provider
	Created     time.Time
	Expires     time.Time
	Nonce       []byte
	WrappedKey  []byte
	aad         []byte
	cipherStart int
	created     string
}

// DataKeyID is what the data key is bound to at the KMS: tsm-bundle:<id>.
func (h *BundleHeader) DataKeyID() string { return "tsm-bundle:" + h.ID }

// ReadBundleHeader reads the header data begins with, refusing (kind
// "format") what 6.30 refuses: no header line within 4 KiB, not JSON,
// another format, members missing or extra, another version, a provider
// other than aws, gcp or azure, a nonce not 12 bytes, a time not
// YYYY-MM-DDTHH:MM:SSZ, a header not in canonical form, no ciphertext.
func ReadBundleHeader(data []byte) (*BundleHeader, error) {
	bad := func(why string) (*BundleHeader, error) {
		return nil, errorf("format", "", "not a tsm bundle: %s", why)
	}
	limit := len(data)
	if limit > maxBundleHeader+1 {
		limit = maxBundleHeader + 1
	}
	end := bytes.IndexByte(data[:limit], '\n')
	if end < 0 {
		return bad("no header line")
	}
	line := data[:end+1]
	var h map[string]any
	if decodeJSON(line, &h) != nil || h == nil {
		return bad("the header is not JSON")
	}
	if h["format"] != BundleFormat {
		return bad("the header names another format")
	}
	members := []string{"created", "expires", "format", "id", "kms", "nonce", "version", "wrappedKey"}
	if len(h) != len(members) {
		return bad("the header's members or version")
	}
	for _, m := range members {
		if _, ok := h[m]; !ok {
			return bad("the header's members or version")
		}
	}
	if v, ok := h["version"].(json.Number); !ok || v.String() != "1" {
		return bad("the header's members or version")
	}
	kms, ok := h["kms"].(map[string]any)
	provider, _ := kms["provider"].(string)
	key, _ := kms["key"].(string)
	if !ok || len(kms) != 2 || key == "" || (provider != "aws" && provider != "gcp" && provider != "azure") {
		return bad("the KMS key")
	}
	nonceText, _ := h["nonce"].(string)
	wrappedText, _ := h["wrappedKey"].(string)
	nonce, err1 := base64.StdEncoding.DecodeString(nonceText)
	wrapped, err2 := base64.StdEncoding.DecodeString(wrappedText)
	if err1 != nil || err2 != nil || len(nonce) != 12 {
		return bad("the nonce or wrapped key")
	}
	var times [2]time.Time
	for i, name := range []string{"created", "expires"} {
		s, _ := h[name].(string)
		t, err := time.Parse(time.RFC3339, s)
		if !bundleTimestamp.MatchString(s) || err != nil {
			return bad(name)
		}
		times[i] = t
	}
	id, _ := h["id"].(string)
	if id == "" {
		return bad("id")
	}
	canonical, err := canonicalJSON(h)
	if err != nil || canonical+"\n" != string(line) {
		return bad("the header is not in canonical form")
	}
	if len(data) < end+1+16 {
		return bad("no ciphertext")
	}
	return &BundleHeader{
		ID: id, Provider: provider, Key: key, Created: times[0], Expires: times[1],
		Nonce: nonce, WrappedKey: wrapped, aad: line, cipherStart: end + 1, created: h["created"].(string),
	}, nil
}

// Unwrapper unwraps a bundle's data key at the KMS key the header names,
// bound to the header's DataKeyID.
type Unwrapper interface {
	Unwrap(ctx context.Context, header *BundleHeader) ([]byte, error)
}

// UnwrapperFunc is a function as an Unwrapper.
type UnwrapperFunc func(ctx context.Context, header *BundleHeader) ([]byte, error)

// Unwrap calls f.
func (f UnwrapperFunc) Unwrap(ctx context.Context, h *BundleHeader) ([]byte, error) { return f(ctx, h) }

// Bundle is an opened bundle: its values by reference, who it was sealed
// for, when it was sealed and when it expires.
type Bundle struct {
	Header  *BundleHeader
	Subject string
	// Refs are the references in the order they were sealed.
	Refs   []string
	values map[string]*Value
}

// Value is the value sealed under ref (the reference exactly as `tsm
// bundle` was given it, `<tsm reference>[#<field>]`); kind "missing" when
// the bundle holds none.
func (b *Bundle) Value(ref string) (*Value, error) {
	if v, ok := b.values[ref]; ok {
		return v, nil
	}
	return nil, errorf("missing", "", "the bundle holds no value at %q: seal it with that reference", ref)
}

// OpenOptions are the options of OpenBundle.
type OpenOptions struct {
	// Unwrapper unwraps the data key (default: the KMS the header names,
	// reached with the process's cloud identity, NewKMSUnwrapper).
	Unwrapper Unwrapper
	// Now is the time the expiry is checked against (default now).
	Now time.Time
	// AllowExpired opens an expired bundle (never in a function: the
	// values were fixed at deploy, a rotation needs a new bundle).
	AllowExpired bool
}

// OpenBundle opens the bundle data: its data key unwrapped by the KMS key
// its header names (one call), the plaintext opened with AES-256-GCM under
// it with the header line as associated data. Failures are an *Error of
// kind format, expired, kms or sealed.
func OpenBundle(ctx context.Context, data []byte, opts OpenOptions) (*Bundle, error) {
	h, err := ReadBundleHeader(data)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !opts.AllowExpired && !h.Expires.After(now) {
		return nil, errorf("expired", "", "the bundle expired at %s: deploy a new one (tsm bundle)", h.Expires.Format(time.RFC3339))
	}
	unwrapper := opts.Unwrapper
	if unwrapper == nil {
		unwrapper = NewKMSUnwrapper(nil, nil)
	}
	dataKey, err := unwrapper.Unwrap(ctx, h)
	if err != nil {
		return nil, errorf("kms", "", "the KMS key %s:%s did not unwrap the bundle's data key (%v): this function's identity may not decrypt with it, or the key is disabled", h.Provider, h.Key, err)
	}
	defer wipe(dataKey)
	if len(dataKey) != 32 {
		return nil, errorf("kms", "", "the KMS answered a data key of %d bytes", len(dataKey))
	}
	block, _ := aes.NewCipher(dataKey)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, h.Nonce, data[h.cipherStart:], h.aad)
	if err != nil {
		return nil, errorf("sealed", "", "the bundle does not open under its data key: it was changed, or its header belongs to another bundle")
	}
	defer wipe(plain)
	var body struct {
		Created string  `json:"created"`
		Subject *string `json:"subject"`
		Values  []struct {
			Ref      *string `json:"ref"`
			Value    *string `json:"value"`
			Version  *string `json:"version"`
			Encoding string  `json:"encoding"`
		} `json:"values"`
	}
	if json.Unmarshal(plain, &body) != nil || body.Subject == nil || body.Values == nil || body.Created != h.created {
		return nil, errorf("format", "", "the bundle's plaintext is not {created, subject, values}")
	}
	b := &Bundle{Header: h, Subject: *body.Subject, values: map[string]*Value{}}
	for _, v := range body.Values {
		if v.Ref == nil || v.Value == nil || v.Version == nil || (v.Encoding != "" && v.Encoding != "base64") {
			return nil, errorf("format", "", "a value of the bundle is not {ref, value, version[, encoding]}")
		}
		value := &Value{IsText: v.Encoding == "", Version: *v.Version}
		if value.IsText {
			value.bytes = []byte(*v.Value)
		} else {
			raw, err := base64.StdEncoding.DecodeString(*v.Value)
			if err != nil {
				return nil, errorf("format", "", "a binary value of the bundle is no base64")
			}
			value.bytes = raw
		}
		b.Refs = append(b.Refs, *v.Ref)
		b.values[*v.Ref] = value
	}
	return b, nil
}

// OpenBundleFile opens the bundle at path (empty: TSM_BUNDLE, else
// secrets.tsmb in the working directory).
func OpenBundleFile(ctx context.Context, path string, opts OpenOptions) (*Bundle, error) {
	if path == "" {
		path = os.Getenv("TSM_BUNDLE")
	}
	if path == "" {
		path = "secrets.tsmb"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errorf("format", "", "the bundle %s: %v", path, err)
	}
	return OpenBundle(ctx, data, opts)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
