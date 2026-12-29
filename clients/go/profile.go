// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"context"
	"errors"
	"fmt"
)

// Variable is one variable of an environment profile's plan
// (protocol.md 5.9): never a value.
type Variable struct {
	// Name is the environment variable's name.
	Name string
	// Reference is the reference its value is read from.
	Reference string
	// Delivery is how it reaches the command: "env", "file" or "pipe".
	Delivery string
	// Profile is the profile that names it (the profile or an include).
	Profile string
	// Bound are the dimension values of the overlay its reference
	// resolved to.
	Bound map[string]string
}

// Plan is the plan of a profile under its dimensions (profile.plan).
type Plan struct {
	// Profile is the profile's reference as resolved.
	Profile string
	// Dimensions are the values every variable is read under.
	Dimensions map[string]string
	// Description is the profile's description.
	Description string
	// Variables come in order, the includes' first.
	Variables []Variable
	// Digest is the SHA-256 of the plan: what a tsm-env grant names.
	Digest string
}

func stringMap(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			if s, ok := x.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

func planFromMessage(m map[string]any) *Plan {
	str := func(v any) string { s, _ := v.(string); return s }
	p := &Plan{
		Profile:     str(m["profile"]),
		Dimensions:  stringMap(m["dimensions"]),
		Description: str(m["description"]),
		Digest:      str(m["digest"]),
	}
	list, _ := m["variables"].([]any)
	for _, x := range list {
		v, _ := x.(map[string]any)
		delivery := str(v["delivery"])
		if delivery != "file" && delivery != "pipe" {
			delivery = "env"
		}
		p.Variables = append(p.Variables, Variable{
			Name: str(v["name"]), Reference: str(v["reference"]), Delivery: delivery,
			Profile: str(v["profile"]), Bound: stringMap(v["bound"]),
		})
	}
	return p
}

// request is the profile member of a getMany reading the plan's values.
func (p *Plan) request() map[string]any {
	dims := map[string]any{}
	for k, v := range p.Dimensions {
		dims[k] = v
	}
	return map[string]any{"ref": p.Profile, "dims": dims, "digest": p.Digest}
}

// WithProfile names the plan whose values a GetMany reads (protocol.md 5.9).
func WithProfile(plan *Plan) RequestOption {
	return func(o *requestOptions) { o.profile = plan }
}

// LoadedProfile is a profile loaded with its values: one Result per
// variable of Plan, in its order. Close overwrites the values.
type LoadedProfile struct {
	Plan    *Plan
	Results []Result
}

// FirstError is the first variable's error, or nil.
func (l *LoadedProfile) FirstError() error {
	for _, r := range l.Results {
		if r.Err != nil {
			return r.Err
		}
	}
	return nil
}

// Environment is the text values of the variables delivered by "env",
// name → value: what to add to a child process's environment. It fails
// with the first error, or as malformed for a binary value.
func (l *LoadedProfile) Environment() (map[string]string, error) {
	env := map[string]string{}
	for i, v := range l.Plan.Variables {
		if v.Delivery != "env" {
			continue
		}
		if i >= len(l.Results) {
			return nil, &Error{KindMalformed, v.Name + " has no value", nil}
		}
		if l.Results[i].Err != nil {
			return nil, l.Results[i].Err
		}
		value := l.Results[i].Value
		if value.Encoding == "base64" {
			return nil, &Error{KindMalformed, v.Name + " is binary and cannot be an environment variable", nil}
		}
		text, err := value.Text()
		if err != nil {
			return nil, err
		}
		env[v.Name] = text
	}
	return env, nil
}

// Close overwrites every value.
func (l *LoadedProfile) Close() error {
	for _, r := range l.Results {
		if r.Value != nil {
			_ = r.Value.Close()
		}
	}
	return nil
}

// ResolveProfile answers the plan of environment profile profile under
// dims (protocol.md 5.9): its variables with their references, deliveries
// and the overlays that won, never a value. It fails as [KindUnsupported]
// without sending anything when the service does not offer the feature
// profiles.
func (c *Client) ResolveProfile(ctx context.Context, profile string, dims map[string]string) (*Plan, error) {
	conn, err := c.connected(ctx)
	if err != nil {
		return nil, err
	}
	if !conn.welcomeOf().Offers("profiles") {
		return nil, &Error{KindUnsupported, "the service does not offer environment profiles",
			map[string]any{"features": []any{"profiles"}}}
	}
	if namesRealm(profile) {
		if err := c.requireRealms(ctx); err != nil {
			return nil, err
		}
	}
	d := map[string]any{}
	for k, v := range dims {
		d[k] = v
	}
	a, err := c.request(ctx, message{"op": "profile.resolve", "profile": profile, "dims": d}, requestOptionsOf(nil))
	if err != nil {
		return nil, err
	}
	if a.m["op"] != "profile.plan" {
		return nil, protocolError(fmt.Sprintf("profile.resolve was answered %v", a.m["op"]))
	}
	return planFromMessage(a.m), nil
}

// LoadProfile loads environment profile profile under dims (protocol.md
// 5.9): its plan, then every variable's value in one GetMany naming the
// plan, so one approval covers them all. A profile changed between the two
// (malformed, reason profile_changed) is resolved once more. NoWait,
// WithTimeout, WithProgress and WaitOnRateLimit apply to the GetMany.
// Close the answer.
func (c *Client) LoadProfile(ctx context.Context, profile string, dims map[string]string, options ...RequestOption) (*LoadedProfile, error) {
	for attempt := 0; ; attempt++ {
		plan, err := c.ResolveProfile(ctx, profile, dims)
		if err != nil {
			return nil, err
		}
		if len(plan.Variables) == 0 {
			return &LoadedProfile{Plan: plan}, nil
		}
		requests := make([]Request, len(plan.Variables))
		for i, v := range plan.Variables {
			requests[i] = Request{Ref: v.Reference, Dimensions: plan.Dimensions}
		}
		all := append(append([]RequestOption{}, options...), WithProfile(plan))
		results, err := c.GetMany(ctx, requests, all...)
		if err == nil {
			return &LoadedProfile{Plan: plan, Results: results}, nil
		}
		var e *Error
		if attempt > 0 || !errors.As(err, &e) || e.Reason() != "profile_changed" {
			return nil, err
		}
	}
}
