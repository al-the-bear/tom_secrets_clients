// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"
)

// GatewayContext is the context a member signs a gateway session under.
const GatewayContext = "tsm-gateway-v1"

// SessionLifetime is how long a gateway session lasts (protocol.md 6.30).
const SessionLifetime = 15 * time.Minute

const groupMembersLabel = "tsm-groupmembers-v1"

var groupMembersFields = []string{"group", "version", "members", "approvers", "written", "writer"}

// Binding is what a function's platform proof is bound to for a session:
// SHA-256 of lp("tsm-gateway-v1") || lp(group) || nonce, in hex.
func Binding(group string, nonce []byte) string {
	var b bytes.Buffer
	b.Write(lps(GatewayContext))
	b.Write(lps(group))
	b.Write(nonce)
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}

// sessionBytes is what the member signs: nonce || lp(subject) || lp(token)
// || lp(tls).
func sessionBytes(nonce []byte, subject, token, tls string) []byte {
	var b bytes.Buffer
	b.Write(nonce)
	b.Write(lps(subject))
	b.Write(lps(token))
	b.Write(lps(tls))
	return b.Bytes()
}

// Session is a gateway session the function's check took.
type Session struct {
	Token   string
	Expires time.Time
	Subject string
	// Member is the device name of the group member that answered.
	Member string
	// TLS is the SHA-256 (hex) of the certificate the member signed it for.
	TLS string
}

// CheckSession checks a gateway.session answer as protocol.md 6.30 says:
// the member statement is of group and signed by one of approvers, it
// names the answering identity as an active member, that identity signed
// the session for nonce and the certificate it names, that certificate is
// the connection's (tls, the SHA-256 hex of its DER), and the session has
// not expired. A refusal is an *Error of kind "session" with the reason
// format, group, member, signature, tls or expired.
func CheckSession(answer map[string]any, nonce []byte, group string, approvers []ApproverKey, tls string, now time.Time) (*Session, error) {
	refuse := func(reason, message string) (*Session, error) {
		return nil, &Error{Kind: "session", Reason: reason, Message: message}
	}
	token, ok1 := answer["token"].(string)
	subject, ok2 := answer["subject"].(string)
	expiresText, ok3 := answer["expires"].(string)
	identityText, ok4 := answer["identity"].(string)
	signedTLS, ok5 := answer["tls"].(string)
	statement, ok6 := answer["group"].(map[string]any)
	signatureText, ok7 := answer["signature"].(string)
	if answer["op"] != "gateway.session" || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
		return refuse("format", "not a gateway.session")
	}
	expires, err := time.Parse(time.RFC3339Nano, expiresText)
	if err != nil {
		return refuse("format", "no expiry")
	}
	if !expires.After(now) {
		return refuse("expired", "the session expired at "+expiresText)
	}
	identity, err1 := base64.StdEncoding.DecodeString(identityText)
	signature, err2 := base64.StdEncoding.DecodeString(signatureText)
	if err1 != nil || err2 != nil {
		return refuse("format", "the identity or signature is no base64")
	}
	if statement["group"] != group || !signedByApprover(groupMembersLabel, groupMembersFields, statement, approvers) {
		return refuse("group", "the member statement is not signed by an approver of "+group+" this function trusts")
	}
	id := sha256Hex(identity)
	member := ""
	members, _ := statement["members"].([]any)
	for _, raw := range members {
		m, ok := raw.(map[string]any)
		if ok && m["identity"] == id && m["state"] == "active" {
			member, _ = m["device"].(string)
			if member == "" {
				member = "?"
			}
			break
		}
	}
	if member == "" {
		return refuse("member", "the gateway is not an active member of "+group)
	}
	if !VerifyComposite(identity, sessionBytes(nonce, subject, token, signedTLS), signature, []byte(GatewayContext)) {
		return refuse("signature", "the session is not signed by the member")
	}
	if signedTLS != tls {
		return refuse("tls", "the connection's certificate is not the one the member signed")
	}
	return &Session{Token: token, Expires: expires, Subject: subject, Member: member, TLS: tls}, nil
}
