package runner

import (
	"context"
	"errors"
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
