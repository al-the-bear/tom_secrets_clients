// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The profile.plan frame vector reads as a plan, never a value
// (protocol.md 5.9).
func TestProfilePlanFrame(t *testing.T) {
	v := vectors(t, "frames.json")
	var m map[string]any
	for _, f := range v["frames"].([]any) {
		j, _ := f.(map[string]any)["json"].(map[string]any)
		if j["op"] == "profile.plan" {
			m = j
		}
	}
	if m == nil {
		t.Fatal("no profile.plan frame")
	}
	plan := planFromMessage(m)
	if plan.Profile != "fleet/Profiles/Web" || plan.Description != "the demo web shop" ||
		plan.Digest != strings.Repeat("0", 64) {
		t.Fatalf("plan %+v", plan)
	}
	if !reflect.DeepEqual(plan.Dimensions, map[string]string{"env": "prod"}) {
		t.Fatalf("dimensions %v", plan.Dimensions)
	}
	if len(plan.Variables) != 1 || plan.Variables[0].Name != "DB_PASSWORD" || plan.Variables[0].Delivery != "pipe" {
		t.Fatalf("variables %+v", plan.Variables)
	}
	req := plan.request()
	if req["ref"] != "fleet/Profiles/Web" || req["digest"] != plan.Digest {
		t.Fatalf("request %v", req)
	}
}

func profileValue(t *testing.T, text string) *Value {
	t.Helper()
	v, err := valueFromMessage("fleet/Db", message{
		"op": "value", "value": text, "encoding": "utf8",
		"entry": map[string]any{"store": "fleet", "uuid": "0123456789abcdef0123456789abcdef",
			"source": "github", "fetchedAt": "2026-11-10T12:00:00Z"},
		"bound":   map[string]any{},
		"version": map[string]any{"modified": "2026-11-01T08:30:00Z", "revision": "r1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A loaded profile gives its env variables as an environment, and refuses
// one without its value.
func TestLoadedProfileEnvironment(t *testing.T) {
	plan := &Plan{Profile: "p", Digest: "d", Variables: []Variable{
		{Name: "A", Reference: "a", Delivery: "env"},
		{Name: "B", Reference: "b", Delivery: "file"},
	}}
	loaded := &LoadedProfile{Plan: plan, Results: []Result{{Value: profileValue(t, "one")}, {Value: profileValue(t, "two")}}}
	env, err := loaded.Environment()
	if err != nil || !reflect.DeepEqual(env, map[string]string{"A": "one"}) {
		t.Fatalf("environment %v, %v", env, err)
	}
	if loaded.FirstError() != nil {
		t.Fatal("an error in a loaded profile without one")
	}
	_ = loaded.Close()
	denied := &Error{KindDenied, "no", nil}
	failed := &LoadedProfile{Plan: plan, Results: []Result{{Err: denied}, {Value: profileValue(t, "two")}}}
	if _, err := failed.Environment(); !errors.Is(err, denied) {
		t.Fatalf("environment with a refused variable: %v", err)
	}
}
