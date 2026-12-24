// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package extension

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless/internal/fakegateway"
	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless/internal/fakekms"
)

// TestLambdaEmulator runs the extension in the AWS Lambda Runtime
// Interface Emulator (public.ecr.aws/lambda/provided:al2023) beside a test
// function, against a fake gateway and a fake AWS KMS on this machine, and
// measures its cold start: TSM_LAMBDA_RIE=1 (Docker needed);
// TSM_LAMBDA_RIE_RUNS cold starts per source (default 3).
func TestLambdaEmulator(t *testing.T) {
	if os.Getenv("TSM_LAMBDA_RIE") != "1" {
		t.Skip("set TSM_LAMBDA_RIE=1 to run the Lambda emulator test (Docker)")
	}
	runs := 3
	if n, err := strconv.Atoi(os.Getenv("TSM_LAMBDA_RIE_RUNS")); err == nil && n > 0 {
		runs = n
	}
	dir := t.TempDir()
	arch := runtime.GOARCH
	if out, err := exec.Command("docker", "info", "--format", "{{.Architecture}}").Output(); err == nil {
		switch strings.TrimSpace(string(out)) {
		case "aarch64", "arm64":
			arch = "arm64"
		case "x86_64", "amd64":
			arch = "amd64"
		}
	}
	for target, pkg := range map[string]string{
		"tsm-lambda-extension": "../../cmd/tsm-lambda-extension",
		"bootstrap":            "./testdata/function",
	} {
		build := exec.Command("go", "build", "-trimpath", "-ldflags=-s", "-o", filepath.Join(dir, target), pkg)
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", target, err, out)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "tsm-lambda-extension")); err == nil {
		t.Logf("tsm-lambda-extension: %.1f MB (static, linux/%s)", float64(info.Size())/1e6, arch)
	}

	gateway, err := fakegateway.Start("0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	gateway.SetValue("team/Api/Token", fakegateway.Value{Text: "demo-api-token", Modified: "2026-12-24T10:00:00Z", Revision: "r1"})
	kms, err := fakekms.Start("0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer kms.Close()
	bundle := kms.Seal([]fakekms.BundleValue{{Ref: "team/Api/Token", Value: "demo-bundled-token", Version: "2026-12-24T10:00:00Z r1"}},
		"fn-web-api", time.Now(), time.Now().Add(24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "secrets.tsmb"), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM public.ecr.aws/lambda/provided:al2023\n" +
		"COPY tsm-lambda-extension /opt/extensions/tsm-lambda-extension\n" +
		"COPY bootstrap /var/runtime/bootstrap\n" +
		"COPY secrets.tsmb /var/task/secrets.tsmb\n" +
		"CMD [\"handler\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}
	image := fmt.Sprintf("tsm-lambda-rie-test:%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "build", "-q", "-t", image, dir).CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	defer exec.Command("docker", "rmi", "-f", image).Run()

	approvers, _ := json.Marshal([]any{gateway.Approver.JSON()})
	common := []string{
		"TSM_LAMBDA_REFERENCES=team/Api/Token",
		"AWS_ACCESS_KEY_ID=AKIADEMOFUNCTION0001",
		"AWS_SECRET_ACCESS_KEY=demo-secret-access-key",
		"AWS_SESSION_TOKEN=demo-session-token",
		"AWS_LAMBDA_FUNCTION_NAME=fn-web-api",
	}
	sources := []struct {
		name, want string
		env        []string
	}{
		{"gateway", "demo-api-token", []string{
			fmt.Sprintf("TSM_GATEWAY=https://host.docker.internal:%d", gateway.Port()),
			"TSM_GATEWAY_GROUP=web-api",
			"TSM_GROUP_APPROVERS=" + string(approvers),
		}},
		{"bundle", "demo-bundled-token", []string{
			"TSM_BUNDLE=secrets.tsmb",
			fmt.Sprintf("AWS_ENDPOINT_URL_KMS=http://host.docker.internal:%d", kms.Port()),
		}},
	}
	readyLine := regexp.MustCompile(`ready: \d+ values in ([0-9.]+) ms \(read in ([0-9.]+) ms\)`)
	for _, source := range sources {
		var ready, reads, firstInvokes []float64
		for i := 0; i < runs; i++ {
			args := []string{"run", "-d", "-p", "127.0.0.1::8080"}
			for _, e := range append(append([]string{}, common...), source.env...) {
				args = append(args, "-e", e)
			}
			out, err := exec.Command("docker", append(args, image)...).CombinedOutput()
			if err != nil {
				t.Fatalf("docker run: %v\n%s", err, out)
			}
			container := strings.TrimSpace(string(out))
			func() {
				defer exec.Command("docker", "rm", "-f", container).Run()
				portOut, err := exec.Command("docker", "port", container, "8080/tcp").Output()
				if err != nil {
					t.Fatal(err)
				}
				hostPort := strings.TrimSpace(strings.Split(string(portOut), "\n")[0])
				url := "http://" + hostPort + "/2015-03-31/functions/function/invocations"
				var answer map[string]any
				deadline := time.Now().Add(60 * time.Second)
				var took time.Duration
				for {
					started := time.Now()
					resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(`{"ref":"team/Api/Token"}`)))
					if err == nil {
						took = time.Since(started)
						_ = json.NewDecoder(resp.Body).Decode(&answer)
						resp.Body.Close()
						if resp.StatusCode == 200 {
							break
						}
					}
					if time.Now().After(deadline) {
						logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
						t.Fatalf("%s: no answer: %v\n%s", source.name, err, logs)
					}
					time.Sleep(100 * time.Millisecond)
				}
				body, _ := answer["body"].(map[string]any)
				if answer["status"] != float64(200) || body["value"] != source.want {
					logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
					t.Fatalf("%s: the function got %v\n%s", source.name, answer, logs)
				}
				logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
				if strings.Contains(string(logs), source.want) {
					t.Fatalf("%s: the logs show the value", source.name)
				}
				if m := readyLine.FindSubmatch(logs); m != nil {
					v, _ := strconv.ParseFloat(string(m[1]), 64)
					ready = append(ready, v)
					r, _ := strconv.ParseFloat(string(m[2]), 64)
					reads = append(reads, r)
				} else {
					t.Fatalf("%s: no ready line\n%s", source.name, logs)
				}
				firstInvokes = append(firstInvokes, float64(took.Microseconds())/1000)
			}()
		}
		t.Logf("%s: extension ready %s ms after its start, of which reading the values %s ms; first invocation round trip %s ms (%d cold starts)",
			source.name, stats(ready), stats(reads), stats(firstInvokes), runs)
	}
}

// stats is "median (min–max)".
func stats(v []float64) string {
	if len(v) == 0 {
		return "n/a"
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return fmt.Sprintf("%.1f (%.1f–%.1f)", s[len(s)/2], s[0], s[len(s)-1])
}
