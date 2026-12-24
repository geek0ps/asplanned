package azrun

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func init() { pause = time.Millisecond }

const testScope = "/subscriptions/s/resourceGroups/a"

// One reading that says the permissions are gone isn't enough: Azure's
// servers don't all learn of it at once.
func TestWaitGoneNeedsReadingsInARow(t *testing.T) {
	calls := 0
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 2 || calls == 5 { // still in effect on another server
			fmt.Fprint(w, `{"value":[{"actions":["x/write"],"notActions":[]}]}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	if err := WaitGone(context.Background(), c, map[string][]string{testScope: {"x/write"}}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if calls != 5+goneReadings {
		t.Errorf("returned after %d readings, want %d", calls, 5+goneReadings)
	}
}

func TestRevokeRetries(t *testing.T) {
	fails := 7 // more than one request's own tries
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		if fails > 0 {
			fails--
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	if err := c.Revoke(context.Background(), &Grants{Assignments: []string{"/a1"}, Roles: []string{"/r1"}}); err != nil {
		t.Error(err)
	}
}

func TestRevokeSaysWhatIsLeft(t *testing.T) {
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a2":
			w.WriteHeader(http.StatusBadRequest)
		case "/r2":
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "RoleDefinitionHasAssignments")
		}
	})
	err := c.Revoke(context.Background(), &Grants{Assignments: []string{"/a1", "/a2"}, Roles: []string{"/r1", "/r2"}})
	var left *LeftoverError
	if !errors.As(err, &left) || !slices.Equal(left.Assignments, []string{"/a2"}) || !slices.Equal(left.Roles, []string{"/r2"}) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "/a2") || !strings.Contains(err.Error(), "/r2") {
		t.Errorf("message: %v", err)
	}
}

// If the assignments of an expired role can't be listed, it isn't removed.
func TestCleanExpiredReportsAFailedList(t *testing.T) {
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/roleDefinitions") {
			fmt.Fprintf(w, `{"value":[{"name":"g","properties":{"roleName":"asplanned-x-0","description":"expires 2020-01-01T00:00:00Z","assignableScopes":[%q]}}]}`, testScope)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	if n, err := c.CleanExpired(context.Background(), "s", time.Now()); n != 0 || err == nil {
		t.Errorf("got %d, %v", n, err)
	}
}

func fakeGraph(t *testing.T, h http.HandlerFunc) *Graph {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	old := GraphEndpoint
	GraphEndpoint = srv.URL
	t.Cleanup(func() { GraphEndpoint = old })
	return NewGraph(fakeCred{})
}

func TestGraph(t *testing.T) {
	ctx := context.Background()
	posts := 0
	g := fakeGraph(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "api-version") {
			t.Errorf("api-version sent to Graph: %s", r.URL)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/checkMemberGroups"):
			posts++
			fmt.Fprintf(w, `{"value":["in-%d"]}`, posts)
		case r.URL.RawQuery == "page=2":
			fmt.Fprint(w, `{"value":[{"id":"o2","appId":"app2"}]}`)
		case strings.HasSuffix(r.URL.Path, "/ownedObjects"):
			fmt.Fprintf(w, `{"value":[{"id":"o1"}],"@odata.nextLink":%q}`, GraphEndpoint+r.URL.Path+"?page=2")
		}
	})
	if in, err := g.MemberOf(ctx, "sp", make([]string, 21)); err != nil || !slices.Equal(in, []string{"in-1", "in-2"}) {
		t.Errorf("groups %v, %v", in, err)
	}
	if ids, err := g.Owned(ctx, "sp"); err != nil || !slices.Equal(ids, []string{"o1", "o2", "app2"}) {
		t.Errorf("owned %v, %v", ids, err)
	}
	for code, denied := range map[int]bool{http.StatusForbidden: true, http.StatusNotFound: false} {
		g := fakeGraph(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		if _, err := g.Owned(ctx, "sp"); err == nil || errors.Is(err, ErrNoDirectoryAccess) != denied {
			t.Errorf("%d: got %v", code, err)
		}
	}
	g = fakeGraph(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":[],"@odata.nextLink":"https://attacker.example/steal"}`)
	})
	if _, err := g.Owned(ctx, "sp"); err == nil {
		t.Error("followed a link to another host")
	}
}

// The next identity is asked only when one may not read the directory.
func TestDirectoryAsksTheNextIdentity(t *testing.T) {
	codes := []int{http.StatusForbidden, http.StatusOK}
	calls := 0
	g := fakeGraph(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(codes[calls])
		calls++
		fmt.Fprint(w, `{"value":[{"id":"o"}]}`)
	})
	d := Directory{g, g}
	if ids, err := d.Owned(context.Background(), "sp"); err != nil || !slices.Equal(ids, []string{"o"}) {
		t.Errorf("got %v, %v", ids, err)
	}
	codes, calls = []int{http.StatusForbidden, http.StatusForbidden}, 0
	if _, err := d.Owned(context.Background(), "sp"); !errors.Is(err, ErrNoDirectoryAccess) {
		t.Errorf("neither may read: %v", err)
	}
	codes, calls = []int{http.StatusBadRequest}, 0
	if _, err := d.Owned(context.Background(), "sp"); err == nil || errors.Is(err, ErrNoDirectoryAccess) || calls != 1 {
		t.Errorf("another failure: %v after %d calls", err, calls)
	}
}
