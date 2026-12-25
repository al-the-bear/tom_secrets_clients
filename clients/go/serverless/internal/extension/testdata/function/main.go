// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Command function is the test function of the Lambda emulator test: a
// custom runtime (the Runtime API by hand) whose every invocation reads
// the reference named in the event from tsm-lambda-extension and answers
// what it got. Demo values only.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

func main() {
	api := "http://" + os.Getenv("AWS_LAMBDA_RUNTIME_API") + "/2018-06-01/runtime/invocation/"
	port := os.Getenv("TSM_LAMBDA_PORT")
	if port == "" {
		port = "2774"
	}
	for {
		resp, err := http.Get(api + "next")
		if err != nil {
			os.Exit(1)
		}
		id := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
		var event struct {
			Ref string `json:"ref"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&event)
		resp.Body.Close()
		started := time.Now()
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/v1/value?ref="+url.QueryEscape(event.Ref), nil)
		req.Header.Set("X-Tsm-Token", os.Getenv("AWS_SESSION_TOKEN"))
		answer := map[string]any{}
		if r, err := http.DefaultClient.Do(req); err != nil {
			answer["error"] = err.Error()
		} else {
			body, _ := io.ReadAll(r.Body)
			r.Body.Close()
			answer["status"] = r.StatusCode
			answer["body"] = json.RawMessage(body)
		}
		answer["readMicros"] = time.Since(started).Microseconds()
		out, _ := json.Marshal(answer)
		post, err := http.Post(api+id+"/response", "application/json", bytes.NewReader(out))
		if err == nil {
			post.Body.Close()
		}
	}
}
