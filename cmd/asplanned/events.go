package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"

	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/verify"
)

// readOnly assumes a short session of the apply role limited to actions,
// for asplanned's own reads after the apply.
func readOnly(ctx context.Context, as runner.Assumer, actions ...string) (*runner.Creds, error) {
	doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{
		"Effect": "Allow", "Action": actions, "Resource": "*",
	}}})
	if err != nil {
		return nil, err
	}
	return as.Scoped(ctx, string(doc), nil, 15*time.Minute)
}

// trail is a CloudTrail client for one region whose read-only session is
// renewed before it expires, since the wait can take 15 minutes.
type trail struct {
	as     runner.Assumer
	region string
	mu     sync.Mutex
	c      *cloudtrail.Client
	at     time.Time
}

func (t *trail) LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	t.mu.Lock()
	if t.c == nil || time.Since(t.at) > 10*time.Minute {
		creds, err := readOnly(ctx, t.as, "cloudtrail:LookupEvents")
		if err != nil {
			t.mu.Unlock()
			return nil, fmt.Errorf("assuming a read-only session for CloudTrail: %w", err)
		}
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(t.region),
			config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)))
		if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.c, t.at = cloudtrail.NewFromConfig(cfg), time.Now()
	}
	c := t.c
	t.mu.Unlock()
	return c.LookupEvents(ctx, in, opts...)
}

// checkEvents is --verify-events: it compares the scoped session's CloudTrail
// events with the plan's session policy.
func checkEvents(ctx context.Context, partition, region string, as runner.Assumer, key string, start, marker time.Time, doc policy.Document, known map[string]bool) error {
	fmt.Fprintln(os.Stderr, "asplanned: waiting for CloudTrail to deliver the session's events (up to 15 minutes)")
	regional := &trail{as: as, region: region}
	var global verify.EventsAPI = regional
	if g := globalRegion(partition); region != g {
		global = &trail{as: as, region: g}
	}
	r, err := verify.Events(ctx, verify.EventsQuery{
		AccessKeyID: key, Start: start, Marker: marker,
		Wait: 15 * time.Minute, Every: 30 * time.Second, Margin: 2 * time.Minute,
		Regional: regional, Global: global, Known: known,
	}, doc)
	for _, d := range r.Denied {
		fmt.Fprintf(os.Stderr, "asplanned: warning: refused write attempt: %s\n", d)
	}
	var errs []error
	if len(r.Findings) > 0 {
		errs = append(errs, fmt.Errorf("--verify-events: the session made writes outside the plan's session policy. Check them now:\n  - %s", strings.Join(r.Findings, "\n  - ")))
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("--verify-events couldn't finish, so treat the apply as unchecked: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	fmt.Fprintf(os.Stderr, "asplanned: --verify-events passed (%d write events match the plan's session policy)\n", r.Checked)
	return nil
}
