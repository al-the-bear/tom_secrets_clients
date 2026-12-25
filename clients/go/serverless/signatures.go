// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// lp is protocol.md 9.1's length prefix: the length as 4 bytes big-endian,
// then the bytes.
func lp(data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], data)
	return out
}

func lps(text string) []byte { return lp([]byte(text)) }

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// The composite signature of the service identity (RFC 10073,
// id-MLDSA65-Ed25519-SHA512, as tom_pqc's MlDsa65Ed25519 makes it).
const (
	compositePrefix    = "CompositeAlgorithmSignatures2025"
	compositeLabel     = "COMPSIG-MLDSA65-Ed25519-SHA512"
	compositePKSize    = mldsa65.PublicKeySize + ed25519.PublicKeySize
	compositeSigSize   = mldsa65.SignatureSize + ed25519.SignatureSize
	maxCompositeCtx    = 255
	approverKeyIDLabel = "tsm-approver-key-v1"
)

// compositeRepresentative is the message both halves sign: the prefix, the
// label, the context's length and the context, then SHA-512 of message.
func compositeRepresentative(message, context []byte) []byte {
	digest := sha512.Sum512(message)
	out := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(context)+len(digest))
	out = append(out, compositePrefix...)
	out = append(out, compositeLabel...)
	out = append(out, byte(len(context)))
	out = append(out, context...)
	return append(out, digest[:]...)
}

// VerifyComposite reports whether signature is a valid composite ML-DSA-65
// + Ed25519 signature of message under publicKey (ML-DSA-65's key, then
// Ed25519's) and the application context: both halves must verify.
// Malformed input is an invalid signature.
func VerifyComposite(publicKey, message, signature, context []byte) bool {
	if len(publicKey) != compositePKSize || len(signature) != compositeSigSize ||
		len(context) > maxCompositeCtx {
		return false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(publicKey[:mldsa65.PublicKeySize]); err != nil {
		return false
	}
	m := compositeRepresentative(message, context)
	if !mldsa65.Verify(&pk, m, []byte(compositeLabel), signature[:mldsa65.SignatureSize]) {
		return false
	}
	return ed25519.Verify(publicKey[mldsa65.PublicKeySize:], m, signature[mldsa65.SignatureSize:])
}

// ApproverKey is the public half of a group approver's key (protocol.md
// 9.2): an Ed25519 and an ML-DSA-65 key used together.
type ApproverKey struct {
	Ed25519 []byte
	MLDSA65 []byte
}

// KeyID is the key's id: the first 16 bytes of SHA-256(lp(label) ||
// lp(ed25519) || lp(ml-dsa-65)) in lower-case hex.
func (k ApproverKey) KeyID() string {
	var b bytes.Buffer
	b.Write(lps(approverKeyIDLabel))
	b.Write(lp(k.Ed25519))
	b.Write(lp(k.MLDSA65))
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:16])
}

// ParseApproverKeys reads the group's approver keys as `tsm groups bundle`
// prints them (TSM_GROUP_APPROVERS): a JSON array whose items are each
// {"ed25519", "mlDsa65"} (base64) or {"device", "approverKey": {...}}.
func ParseApproverKeys(data []byte) ([]ApproverKey, error) {
	var items []map[string]any
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, errorf("malformed", "", "the approver keys are a JSON array of keys: %v", err)
	}
	keys := make([]ApproverKey, 0, len(items))
	for _, item := range items {
		if inner, ok := item["approverKey"].(map[string]any); ok {
			item = inner
		}
		ed, err1 := decodeB64Member(item, "ed25519", ed25519.PublicKeySize)
		ml, err2 := decodeB64Member(item, "mlDsa65", mldsa65.PublicKeySize)
		if err1 != nil || err2 != nil {
			return nil, errorf("malformed", "", "an approver key is {ed25519, mlDsa65} in base64")
		}
		keys = append(keys, ApproverKey{Ed25519: ed, MLDSA65: ml})
	}
	if len(keys) == 0 {
		return nil, errorf("malformed", "", "no approver key to trust")
	}
	return keys, nil
}

func decodeB64Member(m map[string]any, name string, size int) ([]byte, error) {
	s, ok := m[name].(string)
	if !ok {
		return nil, fmt.Errorf("no %s", name)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("bad %s", name)
	}
	return b, nil
}

// memberText is the text a member of a signed workload document is signed
// as: a string as is, an object or array as canonical JSON, a number as
// written, a bool as true/false, absent as the empty string.
func memberText(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", nil
	case string:
		return x, nil
	case json.Number:
		return x.String(), nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	default:
		return canonicalJSON(x)
	}
}

// signedBytes is protocol.md 9.3's signed bytes of object under label:
// lp(label), then lp(member text) of each member of fields in order.
func signedBytes(label string, fields []string, object map[string]any) ([]byte, error) {
	var b bytes.Buffer
	b.Write(lps(label))
	for _, name := range fields {
		text, err := memberText(object[name])
		if err != nil {
			return nil, err
		}
		b.Write(lps(text))
	}
	return b.Bytes(), nil
}

// signedByApprover answers whether one key of trusted signed object under
// label with both Ed25519 and ML-DSA-65 (9.4: both required, the same key
// id, ML-DSA-65 with the label as its context).
func signedByApprover(label string, fields []string, object map[string]any, trusted []ApproverKey) bool {
	message, err := signedBytes(label, fields, object)
	if err != nil {
		return false
	}
	items, _ := object["signatures"].([]any)
	for _, key := range trusted {
		id := key.KeyID()
		var pk mldsa65.PublicKey
		if pk.UnmarshalBinary(key.MLDSA65) != nil || len(key.Ed25519) != ed25519.PublicKeySize {
			continue
		}
		var edOK, mlOK bool
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok || item["keyId"] != id {
				continue
			}
			s, _ := item["sig"].(string)
			sig, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				continue
			}
			switch item["alg"] {
			case "ed25519":
				edOK = edOK || ed25519.Verify(key.Ed25519, message, sig)
			case "ml-dsa-65":
				mlOK = mlOK || mldsa65.Verify(&pk, message, []byte(label), sig)
			}
		}
		if edOK && mlOK {
			return true
		}
	}
	return false
}
