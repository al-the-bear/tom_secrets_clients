// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Proof makes the function's platform proof (protocol.md 6.27) for a
// session whose binding is the argument: {"kind": ..., then "request" for
// aws-sts or "jwt" for the others}.
type Proof func(ctx context.Context, binding string) (map[string]any, error)

const (
	// awsServerIDHeader is the signed header naming what the proof is for.
	awsServerIDHeader = "x-tom-server-id"
	// awsNonceHeader carries a fresh random nonce, signed in: SigV4 dates
	// have one-second resolution, so without it two proofs of one second
	// would be the same request, which the verifier refuses as replayed.
	awsNonceHeader    = "x-tom-nonce"
	awsSTSBody        = "Action=GetCallerIdentity&Version=2011-06-15"
	awsSTSContentType = "application/x-www-form-urlencoded; charset=utf-8"
	// azureProofAudience is the resource an Azure proof's token is for.
	azureProofAudience = "api://tsm-enroll"
	defaultTokenPath   = "/var/run/secrets/tokens/tsm"
)

// AWSIdentityProof is the aws-sts proof: STS GetCallerIdentity signed with
// SigV4 by credentials, with the header x-tom-server-id naming serverID and
// a fresh x-tom-nonce, as base64url (no padding) of {"method", "url",
// "headers", "body"}: what the gateway sends to STS to learn the caller's
// role (tom_core's TomAwsIdentityProof).
func AWSIdentityProof(c AWSCredentials, serverID, region string, now time.Time) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	return awsIdentityProof(c, serverID, region, base64.RawURLEncoding.EncodeToString(nonce), now)
}

func awsIdentityProof(c AWSCredentials, serverID, region, nonce string, now time.Time) string {
	endpoint := "https://sts.amazonaws.com/"
	if region != "us-east-1" {
		endpoint = "https://sts." + region + ".amazonaws.com/"
	}
	target, _ := url.Parse(endpoint)
	headers := sigV4(c, region, "sts", http.MethodPost, target,
		map[string]string{"content-type": awsSTSContentType, awsServerIDHeader: serverID, awsNonceHeader: nonce},
		[]byte(awsSTSBody), now)
	data, _ := json.Marshal(map[string]any{
		"method": "POST", "url": endpoint, "headers": headers, "body": awsSTSBody,
	})
	return base64.RawURLEncoding.EncodeToString(data)
}

// ProofFromEnvironment makes the proof of kind (aws-sts, gcp, azure,
// kubernetes; empty: TSM_GATEWAY_PROOF, else aws-sts where AWS credentials,
// a Lambda function or a role ARN are, kubernetes where the projected token
// is, else gcp) from env (nil: the process's):
//
//   - aws-sts: the function's role (AWSCredentialsFromEnvironment) signing
//     GetCallerIdentity for TSM_GATEWAY_AWS_REGION (default us-east-1);
//   - gcp: the metadata server's identity token for the audience
//     tsm-enroll:<binding> (GCE_METADATA_HOST names another server);
//   - azure: the managed identity's token for api://tsm-enroll;
//   - kubernetes: the projected token at TSM_GATEWAY_TOKEN_PATH (default
//     /var/run/secrets/tokens/tsm).
func ProofFromEnvironment(kind string, env func(string) string, client *http.Client) Proof {
	if env == nil {
		env = os.Getenv
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	tokenPath := env("TSM_GATEWAY_TOKEN_PATH")
	if tokenPath == "" {
		tokenPath = defaultTokenPath
	}
	if kind == "" {
		kind = env("TSM_GATEWAY_PROOF")
	}
	if kind == "" {
		_, statErr := os.Stat(tokenPath)
		switch {
		case env("AWS_ACCESS_KEY_ID") != "" || env("AWS_LAMBDA_FUNCTION_NAME") != "" || env("AWS_ROLE_ARN") != "":
			kind = "aws-sts"
		case statErr == nil:
			kind = "kubernetes"
		default:
			kind = "gcp"
		}
	}
	return func(ctx context.Context, binding string) (map[string]any, error) {
		switch kind {
		case "aws-sts":
			c, err := AWSCredentialsFromEnvironment(ctx, env, client)
			if err != nil {
				return nil, err
			}
			region := env("TSM_GATEWAY_AWS_REGION")
			if region == "" {
				region = "us-east-1"
			}
			return map[string]any{"kind": kind, "request": AWSIdentityProof(c, binding, region, time.Now())}, nil
		case "gcp":
			host := env("GCE_METADATA_HOST")
			if host == "" {
				host = "metadata.google.internal"
			}
			q := url.Values{"audience": {"tsm-enroll:" + binding}, "format": {"full"}}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
				"http://"+host+"/computeMetadata/v1/instance/service-accounts/default/identity?"+q.Encode(), nil)
			req.Header.Set("Metadata-Flavor", "Google")
			body, err := do(client, req)
			if err != nil {
				return nil, errorf("transport", "", "the metadata server: %v", err)
			}
			return map[string]any{"kind": kind, "jwt": strings.TrimSpace(string(body))}, nil
		case "azure":
			token, err := azureManagedIdentityToken(ctx, env, client, azureProofAudience)
			if err != nil {
				return nil, err
			}
			return map[string]any{"kind": kind, "jwt": token}, nil
		case "kubernetes":
			b, err := os.ReadFile(tokenPath)
			if err != nil {
				return nil, errorf("transport", "", "the projected token: %v", err)
			}
			return map[string]any{"kind": kind, "jwt": strings.TrimSpace(string(b))}, nil
		default:
			return nil, errorf("malformed", "", "TSM_GATEWAY_PROOF is aws-sts, gcp, azure or kubernetes, not %s", kind)
		}
	}
}

// azureManagedIdentityToken is a token for resource from the managed
// identity: App Service, Functions and Container Apps through
// IDENTITY_ENDPOINT / IDENTITY_HEADER, a VM through the instance metadata
// endpoint; AZURE_CLIENT_ID picks a user-assigned identity.
func azureManagedIdentityToken(ctx context.Context, env func(string) string, client *http.Client, resource string) (string, error) {
	endpoint, header := env("IDENTITY_ENDPOINT"), env("IDENTITY_HEADER")
	appService := endpoint != "" && header != ""
	q := url.Values{"resource": {resource}}
	if id := env("AZURE_CLIENT_ID"); id != "" {
		q.Set("client_id", id)
	}
	if appService {
		q.Set("api-version", "2019-08-01")
	} else {
		endpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
		q.Set("api-version", "2018-02-01")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return "", errorf("transport", "", "%v", err)
	}
	if appService {
		req.Header.Set("X-IDENTITY-HEADER", header)
	} else {
		req.Header.Set("Metadata", "true")
	}
	body, err := do(client, req)
	if err != nil {
		return "", errorf("transport", "", "the managed identity: %v", err)
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &t) != nil || t.AccessToken == "" {
		return "", errorf("transport", "", "the managed identity answered no token")
	}
	return t.AccessToken, nil
}

// azureToken is a token for resource: workload identity
// (AZURE_FEDERATED_TOKEN_FILE with AZURE_CLIENT_ID and AZURE_TENANT_ID,
// exchanged at AZURE_AUTHORITY_HOST, default login.microsoftonline.com)
// when it is set up, else the managed identity.
func azureToken(ctx context.Context, env func(string) string, client *http.Client, resource string) (string, error) {
	file, clientID, tenant := env("AZURE_FEDERATED_TOKEN_FILE"), env("AZURE_CLIENT_ID"), env("AZURE_TENANT_ID")
	if file == "" || clientID == "" || tenant == "" {
		return azureManagedIdentityToken(ctx, env, client, resource)
	}
	assertion, err := os.ReadFile(file)
	if err != nil {
		return "", errorf("transport", "", "the federated token: %v", err)
	}
	authority := strings.TrimSuffix(env("AZURE_AUTHORITY_HOST"), "/")
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {clientID},
		"scope":                 {resource + "/.default"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {strings.TrimSpace(string(assertion))},
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, authority+"/"+tenant+"/oauth2/v2.0/token",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, err := do(client, req)
	if err != nil {
		return "", errorf("transport", "", "the workload identity: %v", err)
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &t) != nil || t.AccessToken == "" {
		return "", errorf("transport", "", "Microsoft Entra answered no token")
	}
	return t.AccessToken, nil
}

// googleAccessToken is the access token of the service account the
// workload runs as, from the metadata server.
func googleAccessToken(ctx context.Context, env func(string) string, client *http.Client) (string, error) {
	host := env("GCE_METADATA_HOST")
	if host == "" {
		host = "metadata.google.internal"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+host+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	body, err := do(client, req)
	if err != nil {
		return "", errorf("transport", "", "the metadata server: %v", err)
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &t) != nil || t.AccessToken == "" {
		return "", errorf("transport", "", "the metadata server answered no token")
	}
	return t.AccessToken, nil
}
