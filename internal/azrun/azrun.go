// Package azrun grants an Azure apply identity the permissions a plan needs
// for one run, waits until they work, and removes them afterwards.
package azrun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/geek0ps/asplanned/internal/azmap"
)

const (
	apiVersion = "2022-04-01"
	// RolePrefix starts the name of every custom role asplanned creates.
	RolePrefix = "asplanned-"
)

// Endpoint is Azure Resource Manager. Tests point it at a fake server.
var Endpoint = "https://management.azure.com"

// Client calls Azure Resource Manager with one identity.
type Client struct {
	cred  azcore.TokenCredential
	http  *http.Client
	graph bool // calls Microsoft Graph instead (see Graph)
}

// pause is the unit of every wait between tries. Tests shorten it.
var pause = time.Second

// New returns a client that authenticates with cred.
func New(cred azcore.TokenCredential) *Client {
	return &Client{cred: cred, http: &http.Client{Timeout: time.Minute}}
}

// do sends one request, retrying network errors and 429/5xx responses: every
// request asplanned makes (PUT with a fixed ID, GET, DELETE) is idempotent.
func (c *Client) do(ctx context.Context, method, path string, body, out any) (int, error) {
	var code int
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			if serr := sleep(ctx, time.Duration(attempt*attempt)*2*pause); serr != nil {
				return code, serr
			}
		}
		code, err = c.once(ctx, method, path, body, out)
		if err == nil || ctx.Err() != nil || (code != 0 && code != http.StatusTooManyRequests && code < 500) {
			return code, err
		}
	}
	return code, err
}

func (c *Client) once(ctx context.Context, method, path string, body, out any) (int, error) {
	scope, base := "https://management.azure.com/.default", Endpoint
	if c.graph {
		scope, base = "https://graph.microsoft.com/.default", GraphEndpoint
	}
	tok, err := c.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		return 0, err
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(b)
	}
	u := base + path
	if !c.graph && !strings.Contains(path, "api-version=") {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		u += sep + "api-version=" + apiVersion
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		return resp.StatusCode, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil && resp.StatusCode < 300 && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// PrincipalID returns the object ID of the identity behind cred, from its
// token, so the caller only needs the apply identity's client ID.
func PrincipalID(ctx context.Context, cred azcore.TokenCredential) (string, error) {
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}})
	if err != nil {
		return "", err
	}
	parts := strings.Split(tok.Token, ".")
	if len(parts) != 3 {
		return "", errors.New("the apply identity's token isn't a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims struct {
		OID string `json:"oid"`
	}
	if err := json.Unmarshal(b, &claims); err != nil || claims.OID == "" {
		return "", errors.New("the apply identity's token has no object ID")
	}
	return claims.OID, nil
}

func newGUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type roleDefinition struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	Properties struct {
		RoleName         string       `json:"roleName"`
		Description      string       `json:"description"`
		Type             string       `json:"type"`
		Permissions      []permission `json:"permissions"`
		AssignableScopes []string     `json:"assignableScopes"`
	} `json:"properties"`
}

type permission struct {
	Actions    []string `json:"actions"`
	NotActions []string `json:"notActions"`
}

type roleAssignment struct {
	ID         string `json:"id,omitempty"`
	Properties struct {
		RoleDefinitionID string `json:"roleDefinitionId"`
		PrincipalID      string `json:"principalId"`
		PrincipalType    string `json:"principalType,omitempty"`
		Scope            string `json:"scope,omitempty"`
		Condition        string `json:"condition,omitempty"`
		ConditionVersion string `json:"conditionVersion,omitempty"`
	} `json:"properties"`
}

// Conditional is a grant whose role assignment carries an Azure ABAC
// condition. It always gets a role of its own: a condition applies to the
// whole assignment.
type Conditional struct {
	Scope     string
	Actions   []string
	Condition string
}

// Grants is what one run created: role assignments and the custom roles
// they use.
type Grants struct {
	Assignments []string // role assignment IDs
	Roles       []string // role definition IDs
	scopes      map[string][]string
}

// Merge combines grants on the same scope and adds read access: everything
// readable in each resource group the run touches, and the subscription
// itself and its resource groups.
func Merge(gs []azmap.Grant, groups []string, subscription string) map[string][]string {
	by := map[string]map[string]bool{}
	addAll := func(scope string, actions ...string) {
		k := strings.ToLower(scope)
		if by[k] == nil {
			by[k] = map[string]bool{"__scope:" + scope: true}
		}
		for _, a := range actions {
			by[k][a] = true
		}
	}
	for _, g := range gs {
		addAll(g.Scope, g.Actions...)
	}
	for _, g := range groups {
		addAll(g, "*/read")
	}
	addAll("/subscriptions/"+subscription, "Microsoft.Resources/subscriptions/read", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Resources/subscriptions/providers/read")
	out := map[string][]string{}
	for _, set := range by {
		var scope string
		var acts []string
		for a := range set {
			if s, ok := strings.CutPrefix(a, "__scope:"); ok {
				scope = s
			} else {
				acts = append(acts, a)
			}
		}
		sort.Strings(acts)
		out[scope] = acts
	}
	return out
}

// Grant creates one custom role per scope, assignable only there, and
// assigns it to principal. Roles are named asplanned-RUNID-N and their
// description says when they expire, so a later run can remove leftovers.
func (c *Client) Grant(ctx context.Context, runID, principal string, scopes map[string][]string, conds []Conditional, expires time.Time) (*Grants, error) {
	g := &Grants{scopes: scopes}
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type role struct {
		scope     string
		actions   []string
		condition string
	}
	var roles []role
	for _, k := range keys {
		roles = append(roles, role{k, scopes[k], ""})
	}
	for _, cg := range conds {
		if cg.Condition == "" {
			return g, fmt.Errorf("conditional grant at %s has no condition", cg.Scope)
		}
		roles = append(roles, role{cg.Scope, cg.Actions, cg.Condition})
	}
	for i, r := range roles {
		scope := r.scope
		var rd roleDefinition
		rd.Properties.RoleName = fmt.Sprintf("%s%s-%d", RolePrefix, runID, i)
		rd.Properties.Description = "Temporary role for one asplanned run; expires " + expires.UTC().Format(time.RFC3339)
		rd.Properties.Type = "CustomRole"
		rd.Properties.Permissions = []permission{{Actions: r.actions, NotActions: []string{}}}
		rd.Properties.AssignableScopes = []string{scope}
		rdID := scope + "/providers/Microsoft.Authorization/roleDefinitions/" + newGUID()
		// Record IDs before creating them: a request that fails on the way
		// back may still have succeeded, and Revoke must remove it (deleting
		// something that doesn't exist is fine).
		g.Roles = append(g.Roles, rdID)
		if _, err := c.do(ctx, http.MethodPut, rdID, rd, nil); err != nil {
			return g, err
		}
		var ra roleAssignment
		ra.Properties.RoleDefinitionID = "/subscriptions/" + subscriptionOf(scope) + "/providers/Microsoft.Authorization/roleDefinitions/" + rdID[strings.LastIndex(rdID, "/")+1:]
		ra.Properties.PrincipalID = principal
		ra.Properties.PrincipalType = "ServicePrincipal"
		if r.condition != "" {
			ra.Properties.Condition = r.condition
			ra.Properties.ConditionVersion = "2.0"
		}
		raID := scope + "/providers/Microsoft.Authorization/roleAssignments/" + newGUID()
		g.Assignments = append(g.Assignments, raID)
		// A new role definition can take a few seconds to be usable.
		deadline := time.Now().Add(2 * time.Minute)
		for {
			_, err := c.do(ctx, http.MethodPut, raID, ra, nil)
			if err == nil {
				break
			}
			// The ID is new to this run, so if Azure says it exists, an
			// earlier try created it and its answer was lost.
			if strings.Contains(err.Error(), "RoleAssignmentExists") {
				break
			}
			if !strings.Contains(err.Error(), "RoleDefinitionDoesNotExist") && !strings.Contains(err.Error(), "PrincipalNotFound") || time.Now().After(deadline) {
				return g, err
			}
			if err := sleep(ctx, 3*time.Second); err != nil {
				return g, err
			}
		}
		if r.condition != "" {
			// The condition is what keeps this grant to the plan: make
			// sure Azure stored it.
			var got roleAssignment
			if _, err := c.do(ctx, http.MethodGet, raID, nil, &got); err != nil {
				return g, err
			}
			if got.Properties.Condition != r.condition || !strings.EqualFold(got.Properties.PrincipalID, principal) {
				return g, fmt.Errorf("role assignment %s came back without its condition", raID)
			}
		}
	}
	return g, nil
}

func subscriptionOf(scope string) string {
	parts := strings.Split(strings.TrimPrefix(scope, "/"), "/")
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// LeftoverError lists what Revoke couldn't delete.
type LeftoverError struct {
	Assignments, Roles []string // IDs
	Err                error
}

func (e *LeftoverError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "couldn't remove %d role assignments and %d roles:", len(e.Assignments), len(e.Roles))
	for _, id := range append(append([]string{}, e.Assignments...), e.Roles...) {
		b.WriteString("\n    " + id)
	}
	b.WriteString("\n  last error: " + e.Err.Error())
	return b.String()
}

func (e *LeftoverError) Unwrap() error { return e.Err }

// Revoke deletes the run's role assignments, then its roles. What fails gets
// a second round (each request is also retried, see do); what is still left
// is returned as a *LeftoverError. Resources deleted during the run take
// their assignments with them, so not found is fine.
func (c *Client) Revoke(ctx context.Context, g *Grants) error {
	left := &LeftoverError{Assignments: g.Assignments, Roles: g.Roles}
	for round := 0; round < 2; round++ {
		if round > 0 {
			if err := sleep(ctx, 5*pause); err != nil {
				break
			}
		}
		left.Assignments, left.Roles, left.Err = c.revokeOnce(ctx, left.Assignments, left.Roles)
		if left.Err == nil {
			return nil
		}
	}
	return left
}

// revokeOnce returns the IDs it couldn't delete.
func (c *Client) revokeOnce(ctx context.Context, assignments, roles []string) (as, rs []string, err error) {
	var errs []error
	for _, id := range assignments {
		if _, err := c.do(ctx, http.MethodDelete, id, nil, nil); err != nil {
			errs = append(errs, err)
			as = append(as, id)
		}
	}
	for _, id := range roles {
		// A role can't be deleted until its assignments are gone
		// everywhere. If one couldn't be deleted, don't wait for it.
		deadline := time.Now().Add(120 * pause)
		if len(as) > 0 {
			deadline = time.Now()
		}
		for {
			_, err := c.do(ctx, http.MethodDelete, id, nil, nil)
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "RoleDefinitionHasAssignments") || time.Now().After(deadline) {
				errs = append(errs, err)
				rs = append(rs, id)
				break
			}
			if err := sleep(ctx, 5*pause); err != nil {
				errs = append(errs, err)
				rs = append(rs, id)
				break
			}
		}
	}
	return as, rs, errors.Join(errs...)
}

// WaitEffective waits until the apply identity (apply) has every granted
// action at every scope, as Azure reports it. Role assignments can take
// minutes to take effect.
func WaitEffective(ctx context.Context, apply *Client, scopes map[string][]string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		missing, err := apply.missing(ctx, scopes)
		if err == nil && len(missing) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("permissions still not in effect after %s: %s", timeout, strings.Join(missing, ", "))
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

func (c *Client) missing(ctx context.Context, scopes map[string][]string) ([]string, error) {
	var missing []string
	for scope, want := range scopes {
		var out struct {
			Value []struct {
				Actions    []string `json:"actions"`
				NotActions []string `json:"notActions"`
			} `json:"value"`
		}
		code, err := c.do(ctx, http.MethodGet, scope+"/providers/Microsoft.Authorization/permissions", nil, &out)
		if err != nil {
			if code == http.StatusForbidden {
				return []string{"read permissions at " + scope}, nil
			}
			return nil, err
		}
		for _, a := range want {
			ok := false
			for _, p := range out.Value {
				if matchesAny(p.Actions, a) && !matchesAny(p.NotActions, a) {
					ok = true
				}
			}
			if !ok {
				missing = append(missing, a+" at "+scope)
			}
		}
	}
	return missing, nil
}

// matchesAny reports whether an action matches any pattern, where * matches
// any run of characters, case-insensitively, as in Azure role definitions.
func matchesAny(patterns []string, action string) bool {
	for _, p := range patterns {
		if wildcard(strings.ToLower(p), strings.ToLower(action)) {
			return true
		}
	}
	return false
}

func wildcard(p, s string) bool {
	for {
		i := strings.IndexByte(p, '*')
		if i < 0 {
			return p == s
		}
		if !strings.HasPrefix(s, p[:i]) {
			return false
		}
		p, s = p[i+1:], s[i:]
		if p == "" {
			return true
		}
		for j := 0; j <= len(s); j++ {
			if wildcard(p, s[j:]) {
				return true
			}
		}
		return false
	}
}

// Standing lists role assignments the apply identity has in the
// subscription. asplanned needs an apply identity with none: any standing
// access would be on top of what the plan allows.
func (c *Client) Standing(ctx context.Context, subscription, principal string) ([]string, error) {
	var ids []string
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Authorization/roleAssignments?$filter=assignedTo('%s')", subscription, principal)
	for path != "" {
		var out struct {
			Value    []roleAssignment `json:"value"`
			NextLink string           `json:"nextLink"`
		}
		if _, err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
			return nil, err
		}
		for _, a := range out.Value {
			ids = append(ids, a.ID)
		}
		path = ""
		if out.NextLink != "" {
			rest, ok := strings.CutPrefix(out.NextLink, Endpoint)
			if !ok || !strings.HasPrefix(rest, "/") {
				return nil, fmt.Errorf("unexpected nextLink %q", out.NextLink)
			}
			path = rest
		}
	}
	return ids, nil
}

// CleanExpired removes leftover asplanned roles (and their assignments)
// whose expiry has passed, for example after a crash.
func (c *Client) CleanExpired(ctx context.Context, subscription string, now time.Time) (int, error) {
	var defs struct {
		Value []roleDefinition `json:"value"`
	}
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Authorization/roleDefinitions?$filter=type+eq+'CustomRole'", subscription)
	if _, err := c.do(ctx, http.MethodGet, path, nil, &defs); err != nil {
		return 0, err
	}
	n := 0
	for _, d := range defs.Value {
		if !strings.HasPrefix(d.Properties.RoleName, RolePrefix) {
			continue
		}
		_, exp, ok := strings.Cut(d.Properties.Description, "expires ")
		t, err := time.Parse(time.RFC3339, exp)
		if !ok || err != nil || now.Before(t) {
			continue
		}
		for _, scope := range d.Properties.AssignableScopes {
			var as struct {
				Value []roleAssignment `json:"value"`
			}
			q := fmt.Sprintf("%s/providers/Microsoft.Authorization/roleAssignments?$filter=atScope()", scope)
			if _, err := c.do(ctx, http.MethodGet, q, nil, &as); err != nil {
				return n, err
			}
			var mine []string
			for _, a := range as.Value {
				if strings.HasSuffix(strings.ToLower(a.Properties.RoleDefinitionID), strings.ToLower(d.Name)) {
					mine = append(mine, a.ID)
				}
			}
			if err := c.Revoke(ctx, &Grants{Assignments: mine}); err != nil {
				return n, err
			}
			if err := c.Revoke(ctx, &Grants{Roles: []string{scope + "/providers/Microsoft.Authorization/roleDefinitions/" + d.Name}}); err != nil {
				return n, err
			}
		}
		n++
	}
	return n, nil
}

// Get reads an ARM path with the granter's identity. path may carry its own
// api-version.
func (c *Client) Get(ctx context.Context, path string, out any) (int, error) {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// ErrNotFound: the scope doesn't exist.
var ErrNotFound = errors.New("NotFound")

// Assignment is a role assignment as Azure reports it.
type Assignment struct {
	ID, Scope, RoleDefinitionID, PrincipalID, PrincipalType, Condition, ConditionVersion string
}

// Assignments lists the role assignments at, above and below a scope.
func (c *Client) Assignments(ctx context.Context, scope string) ([]Assignment, error) {
	var out []Assignment
	path := scope + "/providers/Microsoft.Authorization/roleAssignments"
	for path != "" {
		var page struct {
			Value    []roleAssignment `json:"value"`
			NextLink string           `json:"nextLink"`
		}
		code, err := c.do(ctx, http.MethodGet, path, nil, &page)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			return nil, ErrNotFound
		}
		for _, a := range page.Value {
			out = append(out, Assignment{ID: a.ID, Scope: a.Properties.Scope, RoleDefinitionID: a.Properties.RoleDefinitionID,
				PrincipalID: a.Properties.PrincipalID, PrincipalType: a.Properties.PrincipalType,
				Condition: a.Properties.Condition, ConditionVersion: a.Properties.ConditionVersion})
		}
		path = ""
		if page.NextLink != "" {
			// Only follow links back to Resource Manager.
			rest, ok := strings.CutPrefix(page.NextLink, Endpoint)
			if !ok || !strings.HasPrefix(rest, "/") {
				return nil, fmt.Errorf("unexpected nextLink %q", page.NextLink)
			}
			path = rest
		}
	}
	return out, nil
}

// Check runs the plan's checks with the granter's credentials: each lists
// the resources a grant on a whole group or parent would cover, and fails
// if any of them is not one the plan changes. Anything it can't list fails.
func (c *Client) Check(ctx context.Context, checks []azmap.Check) error {
	var errs []error
	for _, ch := range checks {
		ids := []string{ch.Scope}
		for _, st := range ch.Steps {
			var next []string
			for _, id := range ids {
				got, err := c.list(ctx, id+st.Suffix+"?api-version="+st.APIVersion)
				if err != nil {
					return fmt.Errorf("checking %s: %w", ch, err)
				}
				next = append(next, got...)
			}
			ids = next
		}
		var other []string
		for _, id := range ids {
			if !ch.Allowed[strings.ToLower(id)] {
				other = append(other, id)
			}
		}
		if len(other) > 0 {
			sort.Strings(other)
			errs = append(errs, fmt.Errorf("%s: %s, and the plan doesn't change these:\n    %s", ch.Address, ch.Reason, strings.Join(other, "\n    ")))
		}
	}
	return errors.Join(errs...)
}

// list returns the IDs in a list response, following nextLink on the same
// endpoint only (the token goes with each request).
func (c *Client) list(ctx context.Context, path string) ([]string, error) {
	var ids []string
	for path != "" {
		var out struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		code, err := c.do(ctx, http.MethodGet, path, nil, &out)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			// A wrong path must not look like an empty list.
			return nil, fmt.Errorf("GET %s: not found", path)
		}
		for _, v := range out.Value {
			if v.ID == "" {
				return nil, fmt.Errorf("GET %s: an item has no ID", path)
			}
			ids = append(ids, v.ID)
		}
		cur := path
		path = ""
		if out.NextLink != "" {
			p, ok := strings.CutPrefix(out.NextLink, Endpoint+"/")
			if !ok {
				return nil, fmt.Errorf("GET %s: nextLink leaves %s", cur, Endpoint)
			}
			path = "/" + p
		}
	}
	return ids, nil
}

// goneReadings is how many readings in a row must say the permissions are
// gone. Azure answers from several servers, which don't all learn of a
// removed role assignment at once.
const goneReadings = 4

// WaitGone waits until the apply identity (apply) has none of the actions
// at any of the scopes, as Azure reports it goneReadings times in a row:
// after Revoke, role assignments can take minutes to stop working. No access
// at all to a scope (403) counts as gone.
func WaitGone(ctx context.Context, apply *Client, scopes map[string][]string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	gone := 0
	for {
		left, err := apply.still(ctx, scopes)
		if err == nil && len(left) == 0 {
			if gone++; gone == goneReadings {
				return nil
			}
		} else {
			gone = 0
		}
		// Readings that agree so far may finish after the deadline.
		if gone == 0 && time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("still in effect after %s: %s", timeout, strings.Join(left, ", "))
		}
		if err := sleep(ctx, 5*pause); err != nil {
			return err
		}
	}
}

// still lists the actions the identity still has at each scope.
func (c *Client) still(ctx context.Context, scopes map[string][]string) ([]string, error) {
	var left []string
	for scope, want := range scopes {
		var out struct {
			Value []struct {
				Actions    []string `json:"actions"`
				NotActions []string `json:"notActions"`
			} `json:"value"`
		}
		code, err := c.do(ctx, http.MethodGet, scope+"/providers/Microsoft.Authorization/permissions", nil, &out)
		if code == http.StatusForbidden || code == http.StatusUnauthorized {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, a := range want {
			for _, p := range out.Value {
				if matchesAny(p.Actions, a) && !matchesAny(p.NotActions, a) {
					left = append(left, a+" at "+scope)
					break
				}
			}
		}
	}
	sort.Strings(left)
	return left, nil
}
