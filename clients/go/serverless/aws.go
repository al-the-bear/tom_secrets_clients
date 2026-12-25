// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// AWSCredentials are AWS access keys, with a session token for temporary
// ones.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// AWSCredentialsFromEnvironment finds the function's AWS credentials as the
// AWS SDKs do, in this order: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
// AWS_SESSION_TOKEN (how Lambda gives a function its role); a web identity
// (AWS_ROLE_ARN with AWS_WEB_IDENTITY_TOKEN_FILE: EKS IRSA), exchanged at
// STS; the container credentials endpoint
// (AWS_CONTAINER_CREDENTIALS_FULL_URI or _RELATIVE_URI: ECS, EKS Pod
// Identity, with AWS_CONTAINER_AUTHORIZATION_TOKEN or its _FILE); the
// instance metadata service (IMDSv2).
func AWSCredentialsFromEnvironment(ctx context.Context, env func(string) string, client *http.Client) (AWSCredentials, error) {
	if env == nil {
		env = os.Getenv
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if id, secret := env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" {
		return AWSCredentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: env("AWS_SESSION_TOKEN")}, nil
	}
	if role, file := env("AWS_ROLE_ARN"), env("AWS_WEB_IDENTITY_TOKEN_FILE"); role != "" && file != "" {
		return awsWebIdentity(ctx, env, client, role, file)
	}
	if full, rel := env("AWS_CONTAINER_CREDENTIALS_FULL_URI"), env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); full != "" || rel != "" {
		target := full
		if target == "" {
			target = "http://169.254.170.2" + rel
		}
		token := env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
		if f := env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return AWSCredentials{}, errorf("transport", "", "the container authorization token: %v", err)
			}
			token = strings.TrimSpace(string(b))
		}
		headers := map[string]string{}
		if token != "" {
			headers["Authorization"] = token
		}
		return awsCredentialsJSON(ctx, client, target, headers)
	}
	return awsIMDS(ctx, client)
}

func awsCredentialsJSON(ctx context.Context, client *http.Client, target string, headers map[string]string) (AWSCredentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return AWSCredentials{}, errorf("transport", "", "%v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	body, err := do(client, req)
	if err != nil {
		return AWSCredentials{}, err
	}
	var c struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string
		Token           string
	}
	if json.Unmarshal(body, &c) != nil || c.AccessKeyID == "" {
		return AWSCredentials{}, errorf("transport", "", "the credentials endpoint answered no credentials")
	}
	return AWSCredentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.Token}, nil
}

func awsIMDS(ctx context.Context, client *http.Client) (AWSCredentials, error) {
	const base = "http://169.254.169.254/latest/"
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, base+"api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "300")
	token, err := do(client, req)
	if err != nil {
		return AWSCredentials{}, errorf("transport", "", "no AWS credentials in the environment, and the instance metadata service: %v", err)
	}
	headers := map[string]string{"X-aws-ec2-metadata-token": string(token)}
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, base+"meta-data/iam/security-credentials/", nil)
	req.Header.Set("X-aws-ec2-metadata-token", string(token))
	role, err := do(client, req)
	if err != nil {
		return AWSCredentials{}, err
	}
	name := strings.TrimSpace(strings.SplitN(string(role), "\n", 2)[0])
	return awsCredentialsJSON(ctx, client, base+"meta-data/iam/security-credentials/"+name, headers)
}

func awsWebIdentity(ctx context.Context, env func(string) string, client *http.Client, role, file string) (AWSCredentials, error) {
	jwt, err := os.ReadFile(file)
	if err != nil {
		return AWSCredentials{}, errorf("transport", "", "the web identity token: %v", err)
	}
	region := env("AWS_REGION")
	endpoint := "https://sts.amazonaws.com/"
	if region != "" {
		endpoint = "https://sts." + region + ".amazonaws.com/"
	}
	session := env("AWS_ROLE_SESSION_NAME")
	if session == "" {
		session = "tsm-serverless"
	}
	q := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {role},
		"RoleSessionName":  {session},
		"WebIdentityToken": {strings.TrimSpace(string(jwt))},
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	body, err := do(client, req)
	if err != nil {
		return AWSCredentials{}, err
	}
	var r struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if xml.Unmarshal(body, &r) != nil || r.Credentials.AccessKeyID == "" {
		return AWSCredentials{}, errorf("transport", "", "STS answered no credentials for the web identity")
	}
	c := r.Credentials
	return AWSCredentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
}

// do sends req and answers the body of a 2xx answer.
func do(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, errorf("transport", "", "%s %s: %v", req.Method, req.URL.Redacted(), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, errorf("transport", "", "%s: %v", req.URL.Redacted(), err)
	}
	if resp.StatusCode/100 != 2 {
		return body, &httpStatusError{status: resp.StatusCode, body: string(body), url: req.URL.Redacted()}
	}
	return body, nil
}

type httpStatusError struct {
	status int
	body   string
	url    string
}

func (e *httpStatusError) Error() string {
	b := e.body
	if len(b) > 300 {
		b = b[:300]
	}
	return fmt.Sprintf("%s answered %d: %s", e.url, e.status, b)
}

// sigV4 signs a request as AWS Signature Version 4 does and answers every
// header to send, authorization included (host as well, for a proof that
// carries it). The signed headers are the given ones (lower-cased), host,
// x-amz-date, x-amz-content-sha256 and, with a session token,
// x-amz-security-token: what tom_core's TomAwsV4Signer signs, so a proof
// made here is the one its verifier reads.
func sigV4(c AWSCredentials, region, service, method string, target *url.URL, headers map[string]string, payload []byte, now time.Time) map[string]string {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := amzDate[:8]
	payloadHash := sha256.Sum256(payload)
	all := map[string]string{}
	for k, v := range headers {
		all[strings.ToLower(k)] = v
	}
	all["host"] = target.Host
	all["x-amz-date"] = amzDate
	all["x-amz-content-sha256"] = hex.EncodeToString(payloadHash[:])
	if c.SessionToken != "" {
		all["x-amz-security-token"] = c.SessionToken
	}
	names := make([]string, 0, len(all))
	for k := range all {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, n := range names {
		canonicalHeaders.WriteString(n + ":" + strings.Join(strings.Fields(all[n]), " ") + "\n")
	}
	signed := strings.Join(names, ";")
	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonicalRequest := strings.Join([]string{
		method, path, canonicalQuery(target), canonicalHeaders.String(), signed, all["x-amz-content-sha256"],
	}, "\n")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	crHash := sha256.Sum256([]byte(canonicalRequest))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])
	key := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	all["authorization"] = "AWS4-HMAC-SHA256 Credential=" + c.AccessKeyID + "/" + scope +
		", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(hmacSHA256(key, toSign))
	return all
}

func canonicalQuery(u *url.URL) string {
	q := u.Query()
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{rfc3986(k), rfc3986(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func rfc3986(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
