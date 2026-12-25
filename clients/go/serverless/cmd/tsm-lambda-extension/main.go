// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Command tsm-lambda-extension is an AWS Lambda external extension that
// reads a function's Tom Secrets Manager secrets once at INIT and serves
// them to the function on 127.0.0.1 (protocol.md 6.30, doc/serverless.md).
//
// Install it as /opt/extensions/tsm-lambda-extension (a layer's
// extensions/ folder), built static for the function's architecture:
//
//	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
//	    -ldflags=-s -o extensions/tsm-lambda-extension ./cmd/tsm-lambda-extension
//
// Configuration (the function's environment):
//
//   - TSM_LAMBDA_REFERENCES: the references it reads, `<ref>[#<field>]`,
//     comma-separated or a JSON array;
//   - TSM_BUNDLE: a deploy bundle (relative to the function's code), opened
//     with one KMS call; else the gateway: TSM_GATEWAY, TSM_GATEWAY_GROUP,
//     TSM_GROUP_APPROVERS (and TSM_GATEWAY_PROOF, default aws-sts);
//   - TSM_LAMBDA_PORT (default 2774), TSM_LAMBDA_TOKEN (default
//     AWS_SESSION_TOKEN): the function sends the token in X-Tsm-Token.
//
// The function reads GET http://127.0.0.1:2774/v1/value?ref=<ref>.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"
	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless/internal/extension"
)

func main() {
	started := time.Now()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	config, err := extension.ConfigFromEnvironment(os.Getenv)
	if err != nil {
		fail(err)
	}
	var source extension.Source
	if config.Bundle != "" {
		source = &extension.BundleSource{Path: config.Bundle}
	} else {
		client, err := serverless.GatewayClientFromEnvironment(os.Getenv)
		if err != nil {
			fail(err)
		}
		client.Timeout = 10 * time.Second
		source = extension.GatewaySource{Client: client}
	}
	e := &extension.Extension{Config: config, Source: source, Started: started}
	if err := e.Run(ctx); err != nil && ctx.Err() == nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", extension.Name, err)
	os.Exit(1)
}
