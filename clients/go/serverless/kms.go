// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// KMSUnwrapper unwraps bundle data keys at the cloud KMS the header names
// (tom_core's key-encryption keys, which `tsm bundle` wraps with), with the
// process's cloud identity:
//
//   - AWS KMS: Decrypt signed with SigV4, the encryption context
//     {"tom-data-key": "tsm-bundle:<id>"}; the region from the key ARN, else
//     AWS_REGION; the credentials as AWSCredentialsFromEnvironment finds
//     them;
//   - Google Cloud KMS: :decrypt with the binding as additional
//     authenticated data, the metadata server's token;
//   - Azure Key Vault: unwrapkey (RSA-OAEP-256) of the key version the
//     wrapped key names; the vault answers the frame len(id) || id || data
//     key, whose id must be the binding; workload identity or the managed
//     identity.
type KMSUnwrapper struct {
	// Env reads the environment (nil: the process's).
	Env func(string) string
	// Client sends the requests (nil: a client with a 10 s timeout).
	Client *http.Client
	// AWSEndpoint replaces https://kms.<region>.amazonaws.com/ (default
	// AWS_ENDPOINT_URL_KMS, else AWS_ENDPOINT_URL).
	AWSEndpoint string
	// GCPEndpoint replaces https://cloudkms.googleapis.com/.
	GCPEndpoint string
	// AzureEndpoint replaces the scheme and host of the key's vault (a
	// private endpoint, a test).
	AzureEndpoint string
	// AzureAlgorithm is the unwrap algorithm (default RSA-OAEP-256).
	AzureAlgorithm string
	// Now is the clock for SigV4 (default time.Now).
	Now func() time.Time
}

// NewKMSUnwrapper is a KMSUnwrapper reading env (nil: the process's) and
// sending with client (nil: a default one).
func NewKMSUnwrapper(env func(string) string, client *http.Client) *KMSUnwrapper {
	return &KMSUnwrapper{Env: env, Client: client}
}

func (k *KMSUnwrapper) env(name string) string {
	if k.Env != nil {
		return k.Env(name)
	}
	return os.Getenv(name)
}

func (k *KMSUnwrapper) client() *http.Client {
	if k.Client != nil {
		return k.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

var awsKeyRegion = regexp.MustCompile(`^arn:aws[^:]*:kms:([^:]+):`)

// Unwrap unwraps the header's data key.
func (k *KMSUnwrapper) Unwrap(ctx context.Context, h *BundleHeader) ([]byte, error) {
	switch h.Provider {
	case "aws":
		return k.aws(ctx, h)
	case "gcp":
		return k.gcp(ctx, h)
	case "azure":
		return k.azure(ctx, h)
	}
	return nil, fmt.Errorf("unknown KMS provider %q", h.Provider)
}

func (k *KMSUnwrapper) aws(ctx context.Context, h *BundleHeader) ([]byte, error) {
	region := ""
	if m := awsKeyRegion.FindStringSubmatch(h.Key); m != nil {
		region = m[1]
	}
	if region == "" {
		region = k.env("AWS_REGION")
	}
	if region == "" {
		region = k.env("AWS_DEFAULT_REGION")
	}
	if region == "" {
		return nil, fmt.Errorf("the AWS region is needed: a key ARN names it, else set AWS_REGION")
	}
	endpoint := k.AWSEndpoint
	if endpoint == "" {
		endpoint = k.env("AWS_ENDPOINT_URL_KMS")
	}
	if endpoint == "" {
		endpoint = k.env("AWS_ENDPOINT_URL")
	}
	if endpoint == "" {
		endpoint = "https://kms." + region + ".amazonaws.com/"
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if target.Path == "" {
		target.Path = "/"
	}
	creds, err := AWSCredentialsFromEnvironment(ctx, k.env, k.client())
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]any{
		"KeyId":             h.Key,
		"CiphertextBlob":    base64.StdEncoding.EncodeToString(h.WrappedKey),
		"EncryptionContext": map[string]string{"tom-data-key": h.DataKeyID()},
	})
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	headers := sigV4(creds, region, "kms", http.MethodPost, target, map[string]string{
		"content-type": "application/x-amz-json-1.1",
		"x-amz-target": "TrentService.Decrypt",
	}, payload, now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	for name, value := range headers {
		if name != "host" {
			req.Header.Set(name, value)
		}
	}
	body, err := do(k.client(), req)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Plaintext string
	}
	if json.Unmarshal(body, &answer) != nil || answer.Plaintext == "" {
		return nil, fmt.Errorf("AWS KMS answered no plaintext")
	}
	return base64.StdEncoding.DecodeString(answer.Plaintext)
}

func (k *KMSUnwrapper) gcp(ctx context.Context, h *BundleHeader) ([]byte, error) {
	endpoint := k.GCPEndpoint
	if endpoint == "" {
		endpoint = "https://cloudkms.googleapis.com/"
	}
	token, err := googleAccessToken(ctx, k.env, k.client())
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]string{
		"ciphertext":                  base64.StdEncoding.EncodeToString(h.WrappedKey),
		"additionalAuthenticatedData": base64.StdEncoding.EncodeToString([]byte(h.DataKeyID())),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(endpoint, "/")+"/v1/"+h.Key+":decrypt", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	body, err := do(k.client(), req)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Plaintext string `json:"plaintext"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.Plaintext == "" {
		return nil, fmt.Errorf("Cloud KMS answered no plaintext")
	}
	return base64.StdEncoding.DecodeString(answer.Plaintext)
}

func (k *KMSUnwrapper) azure(ctx context.Context, h *BundleHeader) ([]byte, error) {
	key, err := url.Parse(h.Key)
	if err != nil {
		return nil, err
	}
	segments := strings.Split(strings.Trim(key.Path, "/"), "/")
	if len(segments) < 2 || segments[0] != "keys" {
		return nil, fmt.Errorf("an Azure key is https://<vault>/keys/<name>[/<version>]")
	}
	wrapped := h.WrappedKey
	if len(wrapped) == 0 || wrapped[0] == 0 || len(wrapped) <= 1+int(wrapped[0]) {
		return nil, fmt.Errorf("the wrapped key names no Key Vault key version")
	}
	version := string(wrapped[1 : 1+int(wrapped[0])])
	algorithm := k.AzureAlgorithm
	if algorithm == "" {
		algorithm = "RSA-OAEP-256"
	}
	token, err := azureToken(ctx, k.env, k.client(), "https://vault.azure.net")
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]string{
		"alg":   algorithm,
		"value": base64.RawURLEncoding.EncodeToString(wrapped[1+int(wrapped[0]):]),
	})
	if k.AzureEndpoint != "" {
		base, err := url.Parse(k.AzureEndpoint)
		if err != nil {
			return nil, err
		}
		key.Scheme, key.Host = base.Scheme, base.Host
	}
	target := url.URL{Scheme: key.Scheme, Host: key.Host,
		Path: "/keys/" + segments[1] + "/" + version + "/unwrapkey", RawQuery: "api-version=7.4"}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	body, err := do(k.client(), req)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.Value == "" {
		return nil, fmt.Errorf("Key Vault answered no value")
	}
	frame, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(answer.Value, "="))
	if err != nil {
		return nil, fmt.Errorf("Key Vault answered a value that is no base64url")
	}
	return unframeAzure(frame, h.DataKeyID(), 32)
}

// unframeAzure is the data key a Key Vault frame holds for keyID: the id's
// length in one byte, the id, the key (padded to a multiple of eight); an
// error when the frame records another id.
func unframeAzure(frame []byte, keyID string, keyLength int) ([]byte, error) {
	if len(frame) == 0 {
		return nil, fmt.Errorf("an empty frame")
	}
	n := int(frame[0])
	if len(frame) < 1+n+keyLength {
		return nil, fmt.Errorf("a short frame")
	}
	if string(frame[1:1+n]) != keyID {
		return nil, fmt.Errorf("the wrapped key was not wrapped for the data key %s", keyID)
	}
	return append([]byte(nil), frame[1+n:1+n+keyLength]...), nil
}
