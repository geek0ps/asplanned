package azrun

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
)

// GraphEndpoint is Microsoft Graph. Tests point it at a fake server.
var GraphEndpoint = "https://graph.microsoft.com"

// ErrNoDirectoryAccess: the identity may not read the directory.
var ErrNoDirectoryAccess = errors.New("no permission to read the directory")

// Graph reads group membership and ownership from Microsoft Entra.
type Graph struct{ c *Client }

// NewGraph returns a Graph that authenticates with cred.
func NewGraph(cred azcore.TokenCredential) *Graph {
	return &Graph{&Client{cred: cred, http: &http.Client{Timeout: time.Minute}, graph: true}}
}

func (g *Graph) do(ctx context.Context, method, path string, body, out any) (int, error) {
	code, err := g.c.do(ctx, method, path, body, out)
	if code == http.StatusForbidden {
		return code, fmt.Errorf("%w: %v", ErrNoDirectoryAccess, err)
	}
	return code, err
}

// MemberOf returns which of the groups the service principal is in, directly
// or through other groups.
func (g *Graph) MemberOf(ctx context.Context, sp string, groups []string) ([]string, error) {
	var in []string
	for len(groups) > 0 {
		n := min(len(groups), 20) // the most one request takes
		var out struct {
			Value []string `json:"value"`
		}
		code, err := g.do(ctx, http.MethodPost, "/v1.0/servicePrincipals/"+sp+"/checkMemberGroups", map[string][]string{"groupIds": groups[:n]}, &out)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			return nil, fmt.Errorf("checking groups of service principal %s: not found", sp)
		}
		in = append(in, out.Value...)
		groups = groups[n:]
	}
	return in, nil
}

// Owned returns the object IDs of what the service principal owns, and the
// application (client) IDs of the applications and service principals among
// them.
func (g *Graph) Owned(ctx context.Context, sp string) ([]string, error) {
	var ids []string
	path := "/v1.0/servicePrincipals/" + sp + "/ownedObjects"
	for path != "" {
		var out struct {
			Value []struct {
				ID    string `json:"id"`
				AppID string `json:"appId"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		code, err := g.do(ctx, http.MethodGet, path, nil, &out)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			return nil, fmt.Errorf("listing what service principal %s owns: not found", sp)
		}
		for _, o := range out.Value {
			ids = append(ids, o.ID)
			if o.AppID != "" {
				ids = append(ids, o.AppID)
			}
		}
		path = ""
		if out.NextLink != "" {
			rest, ok := strings.CutPrefix(out.NextLink, GraphEndpoint)
			if !ok || !strings.HasPrefix(rest, "/") {
				return nil, fmt.Errorf("unexpected nextLink %q", out.NextLink)
			}
			path = rest
		}
	}
	return ids, nil
}

// AppID returns a service principal's application (client) ID, or "" if
// there is no such service principal.
func (g *Graph) AppID(ctx context.Context, sp string) (string, error) {
	var out struct {
		AppID string `json:"appId"`
	}
	_, err := g.do(ctx, http.MethodGet, "/v1.0/servicePrincipals/"+sp+"?$select=appId", nil, &out)
	return out.AppID, err
}

// Directory asks each identity in turn, until one may read what is asked.
type Directory []*Graph

func ask[T any](d Directory, f func(*Graph) (T, error)) (T, error) {
	var none T
	err := ErrNoDirectoryAccess
	for _, g := range d {
		var v T
		if v, err = f(g); err == nil || !errors.Is(err, ErrNoDirectoryAccess) {
			return v, err
		}
	}
	return none, err
}

func (d Directory) MemberOf(ctx context.Context, sp string, groups []string) ([]string, error) {
	return ask(d, func(g *Graph) ([]string, error) { return g.MemberOf(ctx, sp, groups) })
}

func (d Directory) Owned(ctx context.Context, sp string) ([]string, error) {
	return ask(d, func(g *Graph) ([]string, error) { return g.Owned(ctx, sp) })
}

func (d Directory) AppID(ctx context.Context, sp string) (string, error) {
	return ask(d, func(g *Graph) (string, error) { return g.AppID(ctx, sp) })
}
