package runner

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/smithy-go"
)

type fakeAliases struct {
	calls  int
	denyAt int
	other  error
}

func (f *fakeAliases) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	f.calls++
	if f.other != nil && f.calls == 1 {
		return nil, f.other
	}
	if f.calls >= f.denyAt {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"}
	}
	return &iam.ListAccountAliasesOutput{}, nil
}

func TestWaitRevokedUntilDenied(t *testing.T) {
	f := &fakeAliases{denyAt: 3, other: errors.New("network blip")}
	if _, err := waitRevoked(context.Background(), f, time.Millisecond, time.Second); err != nil {
		t.Fatal(err)
	}
	if f.calls != 3 {
		t.Errorf("calls = %d, want 3", f.calls)
	}
}

func TestWaitRevokedTimesOut(t *testing.T) {
	f := &fakeAliases{denyAt: 1 << 30}
	if _, err := waitRevoked(context.Background(), f, time.Millisecond, 20*time.Millisecond); err == nil {
		t.Fatal("want an error when the credentials still work")
	}
}

func TestRevokedErrors(t *testing.T) {
	for code, want := range map[string]bool{"AccessDenied": true, "ExpiredToken": true, "InvalidClientTokenId": true, "Throttling": false} {
		if got := revokedError(&smithy.GenericAPIError{Code: code}); got != want {
			t.Errorf("%s: got %v", code, got)
		}
	}
}

// usable is the opposite of fakeAliases: denied until okAt.
type usable struct{ calls, okAt int }

func (u *usable) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	u.calls++
	if u.calls >= u.okAt {
		return &iam.ListAccountAliasesOutput{}, nil
	}
	return nil, &smithy.GenericAPIError{Code: "AccessDenied"}
}

func TestWaitUsableNeedsTheProbe(t *testing.T) {
	u := &usable{okAt: 3}
	if err := waitUsable(context.Background(), u, time.Millisecond, time.Second); err != nil {
		t.Fatal(err)
	}
	if u.calls != 3 {
		t.Errorf("calls = %d", u.calls)
	}
	// A role without iam:ListAccountAliases fails here, rather than
	// looking revoked straight away after the run.
	err := waitUsable(context.Background(), &usable{okAt: 1 << 30}, time.Millisecond, 20*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), ProbeAction) {
		t.Fatalf("want an error naming %s, got %v", ProbeAction, err)
	}
}

type deleter struct{ order []string }

func (d *deleter) DeletePolicy(_ context.Context, in *iam.DeletePolicyInput, _ ...func(*iam.Options)) (*iam.DeletePolicyOutput, error) {
	d.order = append(d.order, *in.PolicyArn)
	return &iam.DeletePolicyOutput{}, nil
}

// The first policy holds the probe, so it is deleted last: the probe is
// refused only once every part is gone.
func TestDeleteProbePolicyLast(t *testing.T) {
	d := &deleter{}
	if err := deleteAll(context.Background(), d, []string{"p1", "p2", "p3"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(d.order, ",") != "p3,p2,p1" {
		t.Errorf("order: %v", d.order)
	}
}

func TestRevokerOnSignals(t *testing.T) {
	// One signal: revoke after the grace period, whether or not the
	// command has exited.
	calls := make(chan struct{}, 4)
	r := NewRevoker(func(context.Context) error { calls <- struct{}{}; return nil })
	sig := make(chan os.Signal, 2)
	stop := r.OnSignals(sig, 20*time.Millisecond, func(string) {})
	sig <- os.Interrupt
	select {
	case <-calls:
	case <-time.After(time.Second):
		t.Fatal("not revoked after the grace period")
	}
	stop()
	if err := r.Revoke(); err != nil || len(calls) != 0 {
		t.Errorf("revoke ran twice or failed: %v", err)
	}

	// Two signals: revoke straight away.
	r = NewRevoker(func(context.Context) error { calls <- struct{}{}; return nil })
	sig = make(chan os.Signal, 2)
	stop = r.OnSignals(sig, time.Hour, func(string) {})
	defer stop()
	sig <- os.Interrupt
	sig <- os.Interrupt
	select {
	case <-calls:
	case <-time.After(time.Second):
		t.Fatal("not revoked on the second signal")
	}
}

func TestRevokerWithoutSignals(t *testing.T) {
	n := 0
	r := NewRevoker(func(context.Context) error { n++; return errors.New("boom") })
	stop := r.OnSignals(make(chan os.Signal), time.Millisecond, func(string) {})
	time.Sleep(10 * time.Millisecond)
	stop()
	if n != 0 {
		t.Fatal("revoked without a signal")
	}
	if r.Revoke() == nil || r.Revoke() == nil || n != 1 {
		t.Errorf("Revoke should run once and keep its error, n=%d", n)
	}
}
