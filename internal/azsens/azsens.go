// Package azsens checks the sensitive Azure changes in a plan (role
// assignments, managed identities, storage accounts)
// against Azure itself: before the run, that the plan doesn't hand out
// privileged roles or give the apply identity access, and builds the ABAC
// conditions that limit role assignment writes; after the run, that nothing
// changed that the plan didn't contain.
package azsens

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

// API is what azsens needs from Azure Resource Manager, as the granter.
type API interface {
	Get(ctx context.Context, path string, out any) (int, error)
	Assignments(ctx context.Context, scope string) ([]azrun.Assignment, error)
}

// Directory is what azsens needs from Microsoft Entra, as the granter.
type Directory interface {
	MemberOf(ctx context.Context, sp string, groups []string) ([]string, error)
	Owned(ctx context.Context, sp string) ([]string, error)
	AppID(ctx context.Context, sp string) (string, error)
}

// Options says who is applying.
type Options struct {
	Subscription string
	// ApplyPrincipal is the apply identity's object ID, ApplyClientID its
	// application (client) ID.
	ApplyPrincipal, ApplyClientID string
	// AllowPrivileged lets the plan assign roles that can change access
	// control (--allow-privileged-role-assignments).
	AllowPrivileged bool
	// Directory finds out whether a planned principal is a group the apply
	// identity is in, or something it owns.
	Directory Directory
}

// Checked is a plan that passed Vet: its role assignments with their role
// definitions resolved, and the conditional grants they need.
type Checked struct {
	RoleAssignments []azmap.RoleAssignment
	Conditionals    []azrun.Conditional
	Accounts        []azmap.Account
	// Groups: for each type created on a whole resource group (lower-case
	// ARM type), those groups. After the run, every resource of the type
	// there must be one the plan contains.
	Groups map[string][]string
	// Warnings are checks that couldn't be made, for the user.
	Warnings []string
}

// Built-in roles that manage access or can take it over. Refused without
// AllowPrivileged.
var privilegedRoles = map[string]string{
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
	"f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
	"b24988ac-6180-42dd-9ccc-ca2a7e6c4a8a": "Contributor",
	"f1a07417-d97a-45cb-824c-7a7467783830": "Managed Identity Operator",
	"e40ec5ca-96e0-45a2-b4ff-59039f2c2b59": "Managed Identity Contributor",
}

// authzProbes are actions that change who can do what. A role that grants
// any of them (after its NotActions) is privileged. The last one stands for
// any Microsoft.Authorization write a wildcard reaches.
var authzProbes = []string{
	"Microsoft.Authorization/roleAssignments/write",
	"Microsoft.Authorization/roleDefinitions/write",
	"Microsoft.Authorization/denyAssignments/write",
	"Microsoft.Authorization/policyAssignments/write",
	"Microsoft.Authorization/policyDefinitions/write",
	"Microsoft.Authorization/policySetDefinitions/write",
	"Microsoft.Authorization/policyExemptions/write",
	"Microsoft.Authorization/locks/write",
	"Microsoft.Authorization/elevateAccess/action",
	"Microsoft.Authorization/roleAssignmentScheduleRequests/write",
	"Microsoft.Authorization/roleEligibilityScheduleRequests/write",
	"Microsoft.Authorization/roleManagementPolicies/write",
	"Microsoft.Authorization/asplannedProbe/write",
	// Paths to access outside Microsoft.Authorization: acting as a managed
	// identity, reading account keys, writing vault access, delegating the
	// subscription to another tenant, data-plane role assignments, running
	// code on a VM.
	"Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
	"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
	"Microsoft.ManagedIdentity/userAssignedIdentities/write",
	"Microsoft.Storage/storageAccounts/listKeys/action",
	"Microsoft.KeyVault/vaults/write",
	"Microsoft.KeyVault/vaults/accessPolicies/write",
	"Microsoft.ManagedServices/registrationAssignments/write",
	"Microsoft.ManagedServices/registrationDefinitions/write",
	"Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments/write",
	"Microsoft.Compute/virtualMachines/runCommand/action",
}

type roleDef struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		RoleName    string `json:"roleName"`
		Type        string `json:"type"`
		Permissions []struct {
			Actions     []string `json:"actions"`
			NotActions  []string `json:"notActions"`
			DataActions []string `json:"dataActions"`
		} `json:"permissions"`
	} `json:"properties"`
}

// privileged says why a role definition can grant or take over access, or
// "".
func privileged(rd roleDef) string {
	if n, ok := privilegedRoles[strings.ToLower(rd.Name)]; ok {
		return n + " can grant or take over access"
	}
	for _, p := range rd.Properties.Permissions {
		if len(p.DataActions) > 0 {
			return fmt.Sprintf("it allows data actions (%s)", strings.Join(p.DataActions, ", "))
		}
		for _, a := range p.Actions {
			l := strings.ToLower(a)
			switch {
			case l == "*" || l == "*/write" || l == "*/action":
				return fmt.Sprintf("it allows %s", a)
			case strings.HasSuffix(l, "/listkeys/action") || (strings.Contains(l, "/list") && strings.HasSuffix(l, "keys/action")):
				return fmt.Sprintf("it allows %s, which reads keys", a)
			case (strings.HasPrefix(l, "microsoft.managedidentity/") || strings.HasPrefix(l, "microsoft.managedservices/")) && !strings.HasSuffix(l, "/read"):
				return fmt.Sprintf("it allows %s", a)
			case strings.HasPrefix(l, "microsoft.keyvault/") && (strings.HasSuffix(l, "/write") || strings.HasSuffix(l, "/*")):
				return fmt.Sprintf("it allows %s", a)
			}
		}
		for _, probe := range authzProbes {
			if matches(p.Actions, probe) && !matches(p.NotActions, probe) {
				return fmt.Sprintf("it allows %s", probe)
			}
		}
		// A literal Microsoft.Authorization write this list doesn't name.
		for _, a := range p.Actions {
			l := strings.ToLower(a)
			if strings.HasPrefix(l, "microsoft.authorization/") && strings.HasSuffix(l, "/write") && !matches(p.NotActions, a) {
				return fmt.Sprintf("it allows %s", a)
			}
		}
	}
	return ""
}

func matches(patterns []string, action string) bool {
	for _, p := range patterns {
		if wildcard(strings.ToLower(p), strings.ToLower(action)) {
			return true
		}
	}
	return false
}

func wildcard(p, s string) bool {
	i := strings.IndexByte(p, '*')
	if i < 0 {
		return p == s
	}
	if !strings.HasPrefix(s, p[:i]) {
		return false
	}
	rest := p[i+1:]
	for j := i; j <= len(s); j++ {
		if wildcard(rest, s[j:]) {
			return true
		}
	}
	return false
}

// Vet checks a mapped plan's sensitive changes with Azure. Problems are
// reasons to refuse the plan; err is a failure to ask Azure.
func Vet(ctx context.Context, api API, res azmap.Result, o Options) (*Checked, []string, error) {
	chk := &Checked{Accounts: res.Accounts, Groups: map[string][]string{}}
	for _, c := range res.Checks {
		t := strings.ToLower(c.Type)
		if t != storageType {
			continue
		}
		if _, ok := parseGroup(c.Scope); ok {
			chk.Groups[t] = append(chk.Groups[t], c.Scope)
		}
	}
	var problems []string
	bad := func(addr, format string, args ...any) {
		problems = append(problems, addr+": "+fmt.Sprintf(format, args...))
	}
	apply := strings.ToLower(o.ApplyPrincipal)

	for _, ra := range res.RoleAssignments {
		if strings.EqualFold(ra.Principal, apply) {
			bad(ra.Address, "assigns a role to the apply identity itself; asplanned never lets the apply identity grant itself access")
			continue
		}
		// A group passes its role to its members, and the plan doesn't show
		// who they are: the apply identity could be one. Azure checks
		// principal_type against the principal, so a stated User or
		// ServicePrincipal can't be a group.
		if ra.Op == tfplan.OpCreate {
			switch strings.ToLower(ra.PrincipalType) {
			case "user", "serviceprincipal":
			case "group":
				if !o.AllowPrivileged {
					bad(ra.Address, "assigns a role to a group, whose members the plan doesn't show (the apply identity could be one); pass --allow-privileged-role-assignments if the plan really should")
					continue
				}
			default:
				bad(ra.Address, "set principal_type (User, ServicePrincipal or Group): Azure then checks it against the principal, which tells asplanned the principal is not a group")
				continue
			}
		}
		var rd roleDef
		if ra.RoleDefinition == "" {
			var list struct {
				Value []roleDef `json:"value"`
			}
			path := ra.Scope + "/providers/Microsoft.Authorization/roleDefinitions?$filter=" + url.QueryEscape("roleName eq '"+ra.RoleName+"'")
			if _, err := api.Get(ctx, path, &list); err != nil {
				return nil, nil, fmt.Errorf("%s: looking up role %q: %w", ra.Address, ra.RoleName, err)
			}
			if len(list.Value) != 1 {
				bad(ra.Address, "role %q matches %d role definitions at %s; set role_definition_id", ra.RoleName, len(list.Value), ra.Scope)
				continue
			}
			rd = list.Value[0]
		} else {
			code, err := api.Get(ctx, "/subscriptions/"+o.Subscription+"/providers/Microsoft.Authorization/roleDefinitions/"+ra.RoleDefinition, &rd)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: reading role definition %s: %w", ra.Address, ra.RoleDefinition, err)
			}
			if code == http.StatusNotFound || rd.Name == "" {
				if ra.Op == tfplan.OpDelete {
					// The role was deleted; the assignment can still be
					// removed, and removing access is never a widening.
					chk.RoleAssignments = append(chk.RoleAssignments, ra)
					continue
				}
				bad(ra.Address, "role definition %s does not exist", ra.RoleDefinition)
				continue
			}
		}
		guid := strings.ToLower(rd.Name)
		if !azmap.IsGUID(guid) {
			bad(ra.Address, "role definition %q has no GUID name", rd.ID)
			continue
		}
		if ra.RoleDefinition != "" && guid != ra.RoleDefinition {
			bad(ra.Address, "role definition %s came back as %s", ra.RoleDefinition, guid)
			continue
		}
		ra.RoleDefinition = guid
		if strings.HasPrefix(rd.Properties.RoleName, azrun.RolePrefix) {
			bad(ra.Address, "assigns %s, one of asplanned's own temporary roles", rd.Properties.RoleName)
			continue
		}
		if ra.Op == tfplan.OpCreate {
			if why := privileged(rd); why != "" && !o.AllowPrivileged {
				bad(ra.Address, "assigns %q, which can grant or take over access (%s); pass --allow-privileged-role-assignments if the plan really should", rd.Properties.RoleName, why)
				continue
			}
		}
		chk.RoleAssignments = append(chk.RoleAssignments, ra)
	}

	if len(problems) == 0 {
		indirect, err := indirectSelfGrants(ctx, chk.RoleAssignments, o)
		if errors.Is(err, azrun.ErrNoDirectoryAccess) {
			chk.Warnings = append(chk.Warnings, "couldn't check whether the apply identity is in, or owns, a principal the plan assigns a role to: "+err.Error()+". Let the granter read the directory (Microsoft Graph Application.Read.All and GroupMember.Read.All), or check it yourself")
		} else if err != nil {
			return nil, nil, fmt.Errorf("checking the plan's principals in Microsoft Entra: %w", err)
		}
		problems = indirect
	}
	if len(problems) > 0 {
		return nil, problems, nil
	}
	chk.Conditionals = Conditionals(chk.RoleAssignments)
	return chk, nil, nil
}

// indirectSelfGrants finds planned role assignments that would give the apply
// identity access through someone else: a group it is in (directly or
// through other groups), a group it owns and could join, or a service
// principal it owns, or whose application it owns, and could sign in as.
func indirectSelfGrants(ctx context.Context, ras []azmap.RoleAssignment, o Options) ([]string, error) {
	var creates []azmap.RoleAssignment
	var groups []string
	for _, ra := range ras {
		if ra.Op != tfplan.OpCreate || strings.EqualFold(ra.PrincipalType, "user") {
			continue
		}
		creates = append(creates, ra)
		if strings.EqualFold(ra.PrincipalType, "group") {
			groups = append(groups, ra.Principal)
		}
	}
	if len(creates) == 0 {
		return nil, nil
	}
	if o.Directory == nil {
		return nil, errors.New("no directory to check them in")
	}
	set := func(ids []string) map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[strings.ToLower(id)] = true
		}
		return m
	}
	in, err := o.Directory.MemberOf(ctx, o.ApplyPrincipal, groups)
	if err != nil {
		return nil, err
	}
	own, err := o.Directory.Owned(ctx, o.ApplyPrincipal)
	if err != nil {
		return nil, err
	}
	member, owned := set(in), set(own)
	var out []string
	for _, ra := range creates {
		p := strings.ToLower(ra.Principal)
		isGroup := strings.EqualFold(ra.PrincipalType, "group")
		owns := owned[p]
		if !owns && !isGroup && len(owned) > 0 {
			app, err := o.Directory.AppID(ctx, p)
			if err != nil {
				return nil, err
			}
			owns = app != "" && owned[strings.ToLower(app)]
		}
		switch {
		case member[p]:
			out = append(out, ra.Address+": assigns a role to group "+ra.Principal+", which the apply identity is in; asplanned never lets the apply identity grant itself access")
		case owns && isGroup:
			out = append(out, ra.Address+": assigns a role to group "+ra.Principal+", which the apply identity owns and could join; asplanned never lets the apply identity grant itself access")
		case owns:
			out = append(out, ra.Address+": assigns a role to service principal "+ra.Principal+", which the apply identity owns and could sign in as; asplanned never lets the apply identity grant itself access")
		}
	}
	return out, nil
}

type pair struct{ role, principal string }

// Conditionals builds, for each role assignment scope, a grant of
// roleAssignments/write and /delete whose ABAC condition allows exactly the
// planned (role definition, principal) pairs: creates are checked against
// the request, deletes against the existing assignment.
func Conditionals(ras []azmap.RoleAssignment) []azrun.Conditional {
	type set struct {
		scope           string
		creates, delets []pair
	}
	by := map[string]*set{}
	var order []string
	for _, ra := range ras {
		k := strings.ToLower(ra.Scope)
		if by[k] == nil {
			by[k] = &set{scope: ra.Scope}
			order = append(order, k)
		}
		p := pair{strings.ToLower(ra.RoleDefinition), strings.ToLower(ra.Principal)}
		if ra.Op == tfplan.OpCreate {
			by[k].creates = appendPair(by[k].creates, p)
		} else {
			by[k].delets = appendPair(by[k].delets, p)
		}
	}
	sort.Strings(order)
	var out []azrun.Conditional
	for _, k := range order {
		s := by[k]
		actions := []string{"Microsoft.Authorization/roleAssignments/read", "Microsoft.Authorization/roleDefinitions/read"}
		var clauses []string
		if len(s.creates) > 0 {
			actions = append(actions, "Microsoft.Authorization/roleAssignments/write")
			clauses = append(clauses, clause("Microsoft.Authorization/roleAssignments/write", "@Request", s.creates))
		}
		if len(s.delets) > 0 {
			actions = append(actions, "Microsoft.Authorization/roleAssignments/delete")
			clauses = append(clauses, clause("Microsoft.Authorization/roleAssignments/delete", "@Resource", s.delets))
		}
		sort.Strings(actions)
		out = append(out, azrun.Conditional{Scope: s.scope, Actions: actions, Condition: strings.Join(clauses, " AND ")})
	}
	return out
}

func appendPair(l []pair, p pair) []pair {
	for _, q := range l {
		if q == p {
			return l
		}
	}
	return append(l, p)
}

// clause is: either the action isn't this one, or the request (or existing
// assignment) is one of the pairs.
func clause(action, source string, pairs []pair) string {
	var alts []string
	for _, p := range pairs {
		// Values are GUIDs, checked by azmap; nothing else reaches here.
		alts = append(alts, fmt.Sprintf("(%s[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {%s} AND %s[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {%s})",
			source, p.role, source, p.principal))
	}
	return fmt.Sprintf("((!(ActionMatches{'%s'})) OR (%s))", action, strings.Join(alts, " OR "))
}

const (
	storageType = "microsoft.storage/storageaccounts"
)

// parseGroup reports whether id is a resource group ID.
func parseGroup(id string) (string, bool) {
	p := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(p) != 4 || !strings.EqualFold(p[0], "subscriptions") || !strings.EqualFold(p[2], "resourceGroups") {
		return "", false
	}
	return id, true
}
