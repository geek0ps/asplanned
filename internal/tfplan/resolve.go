package tfplan

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Deriver works out a referenced attribute of another resource in the plan,
// for example the arn of a role whose name is known.
type Deriver func(target ResourceChange, attr string) (string, bool)

// Resolve returns a known value for key. If the plan shows it as unknown
// because it refers to another resource created in the same plan (for example
// bucket = aws_s3_bucket.this[0].id), Resolve follows the reference and asks
// derive for the other resource's attribute.
//
// References are followed through module inputs (var.x), module outputs
// (module.m.x) and for_each values. An expression can name several things,
// for example cond ? aws_iam_role.a.arn : aws_iam_role.b.arn; which one is
// used isn't known until apply, so if they give different values Resolve
// gives up rather than guess.
//
// Expressions can transform what they reference (trimsuffix, replace,
// templates), and Resolve can't evaluate them. So it only ever returns an
// attribute of a resource the plan creates, never a constant or a value of
// an existing resource: then a transformed value can only name something
// other than what Resolve returned, and the apply fails with AccessDenied
// instead of reaching a resource outside the plan.
func (p *Plan) Resolve(rc ResourceChange, op Op, key string, derive Deriver) (string, bool) {
	if v, ok := rc.Value(op, key); ok {
		return v, true
	}
	if op == OpDelete || p.Configuration == nil {
		return "", false
	}
	// A known value (even "") is the value; only follow unknown ones.
	if u, _ := rc.Change.AfterUnknown[key].(bool); !u {
		return "", false
	}
	cr := p.configResource(rc)
	if cr == nil {
		return "", false
	}
	r := resolver{p: p, derive: derive, self: rc, selfCfg: cr, seen: map[string]bool{}}
	r.expr(rc.ModuleAddress, cr.Expressions[key], 0)
	return r.result()
}

// Unresolved lists the references in key's expression that Resolve can't
// follow, such as local values, data sources and function results, for
// messages.
func (p *Plan) Unresolved(rc ResourceChange, key string) []string {
	cr := p.configResource(rc)
	if cr == nil {
		return nil
	}
	var e expression
	if json.Unmarshal(cr.Expressions[key], &e) != nil {
		return nil
	}
	var out []string
	for _, ref := range e.References {
		if strings.HasPrefix(ref, "local.") || strings.HasPrefix(ref, "data.") {
			out = append(out, ref)
		}
	}
	return out
}

const maxDepth = 16

type resolver struct {
	p       *Plan
	derive  Deriver
	self    ResourceChange
	selfCfg *ConfigResource
	seen    map[string]bool
	found   string
	bad     bool
}

func (r *resolver) add(v string) {
	if v == "" {
		return
	}
	if r.found != "" && r.found != v {
		r.bad = true
	}
	r.found = v
}

func (r *resolver) result() (string, bool) {
	if r.bad || r.found == "" {
		return "", false
	}
	return r.found, true
}

// expr collects the values an expression in module instance scope can take.
func (r *resolver) expr(scope string, raw json.RawMessage, depth int) {
	if len(raw) == 0 || depth > maxDepth || r.bad {
		return
	}
	var e expression
	if json.Unmarshal(raw, &e) != nil {
		return
	}
	for _, ref := range e.References {
		r.ref(scope, ref, depth)
	}
}

func (r *resolver) ref(scope, ref string, depth int) {
	visit := scope + "|" + ref
	if r.seen[visit] {
		return
	}
	r.seen[visit] = true
	switch {
	case strings.HasPrefix(ref, "var."):
		r.variable(scope, strings.TrimPrefix(ref, "var."), depth)
	case strings.HasPrefix(ref, "module."):
		r.moduleOutput(scope, ref, depth)
	case ref == "each.value":
		r.eachValue(scope, depth)
	default:
		rr, ok := parseResourceRef(ref)
		if !ok || rr.attr == "" {
			return
		}
		for _, other := range r.p.ResourceChanges {
			if other.IsManaged() && creates(other) && other.ModuleAddress == scope && other.Type+"."+other.Name == rr.addr && indexMatches(other.Index, rr) {
				if v, ok := r.derive(other, rr.attr); ok {
					r.add(v)
				}
			}
		}
	}
}

// variable follows var.name in a module instance to the expression the
// parent passes for it.
func (r *resolver) variable(scope, name string, depth int) {
	parent, call, ok := splitModule(scope)
	if !ok {
		return // root variables are known at plan time, or not at all
	}
	pm := r.p.configModule(stripIndexes(parent))
	if pm == nil {
		return
	}
	mc, ok := pm.ModuleCalls[call]
	if !ok {
		return
	}
	r.expr(parent, mc.Expressions[name], depth+1)
}

// moduleOutput follows module.name.out (or module.name[k].out) to the
// output's expression in that module instance.
func (r *resolver) moduleOutput(scope, ref string, depth int) {
	rest := strings.TrimPrefix(ref, "module.")
	name, idx, hasIdx, after, ok := splitIndexed(rest)
	if !ok || after == "" {
		return
	}
	out, _, _ := strings.Cut(after, ".")
	base := "module." + name
	if scope != "" {
		base = scope + "." + base
	}
	var instances []string
	if hasIdx {
		instances = []string{base + "[" + idx + "]"}
	} else {
		set := map[string]bool{}
		for _, rc := range r.p.ResourceChanges {
			m := rc.ModuleAddress
			if m == base || strings.HasPrefix(m, base+".") {
				set[base] = true
			} else if strings.HasPrefix(m, base+"[") {
				end := matchingBracket(m, len(base))
				if end > 0 {
					set[m[:end+1]] = true
				}
			}
		}
		for k := range set {
			instances = append(instances, k)
		}
		if len(instances) == 0 {
			instances = []string{base}
		}
	}
	if len(instances) > 1 {
		r.bad = true // several module instances: can't tell which one
		return
	}
	cm := r.p.configModule(stripIndexes(base))
	if cm == nil {
		return
	}
	var o struct {
		Expression json.RawMessage `json:"expression"`
	}
	if json.Unmarshal(cm.Outputs[out], &o) != nil {
		return
	}
	r.expr(instances[0], o.Expression, depth+1)
}

// eachValue follows each.value for the resource being resolved. It only
// resolves when the resource has one instance, so the for_each expression's
// one value is that instance's value.
func (r *resolver) eachValue(scope string, depth int) {
	if scope != r.self.ModuleAddress || r.selfCfg == nil || len(r.selfCfg.ForEachExpression) == 0 {
		return
	}
	n := 0
	for _, other := range r.p.ResourceChanges {
		if other.ModuleAddress == r.self.ModuleAddress && other.Type == r.self.Type && other.Name == r.self.Name && other.Mode == r.self.Mode {
			n++
		}
	}
	if n != 1 {
		return
	}
	r.expr(scope, r.selfCfg.ForEachExpression, depth+1)
}

func (p *Plan) configModule(path string) *Module {
	if p.Configuration == nil {
		return nil
	}
	m := &p.Configuration.RootModule
	if path == "" {
		return m
	}
	for _, part := range strings.Split(path, ".module.") {
		part = strings.TrimPrefix(part, "module.")
		mc, ok := m.ModuleCalls[part]
		if !ok {
			return nil
		}
		m = &mc.Module
	}
	return m
}

func (p *Plan) configResource(rc ResourceChange) *ConfigResource {
	m := p.configModule(stripIndexes(rc.ModuleAddress))
	if m == nil {
		return nil
	}
	addr := rc.Type + "." + rc.Name
	if rc.Mode == "data" {
		addr = "data." + addr
	}
	for i := range m.Resources {
		if m.Resources[i].Address == addr {
			return &m.Resources[i]
		}
	}
	return nil
}

// splitModule splits a module instance address into its parent and the last
// call's name: module.a[0].module.b["x"] -> module.a[0], b.
func splitModule(scope string) (parent, call string, ok bool) {
	if scope == "" {
		return "", "", false
	}
	i := strings.LastIndex(scope, "module.")
	for i > 0 && insideBrackets(scope, i) {
		i = strings.LastIndex(scope[:i], "module.")
	}
	if i < 0 {
		return "", "", false
	}
	last := scope[i+len("module."):]
	name, _, _, _, ok := splitIndexed(last)
	if !ok {
		return "", "", false
	}
	return strings.TrimSuffix(scope[:i], "."), name, true
}

func insideBrackets(s string, pos int) bool {
	depth := 0
	inStr := false
	for i := 0; i < pos; i++ {
		switch c := s[i]; {
		case inStr && c == '\\':
			i++
		case c == '"':
			inStr = !inStr
		case !inStr && c == '[':
			depth++
		case !inStr && c == ']':
			depth--
		}
	}
	return depth > 0
}

func matchingBracket(s string, open int) int {
	inStr := false
	for i := open + 1; i < len(s); i++ {
		switch c := s[i]; {
		case inStr && c == '\\':
			i++
		case c == '"':
			inStr = !inStr
		case !inStr && c == ']':
			return i
		}
	}
	return -1
}

// splitIndexed splits name[idx].rest into its parts. idx is the text inside
// the brackets, still quoted for strings.
func splitIndexed(s string) (name, idx string, hasIdx bool, rest string, ok bool) {
	end := strings.IndexAny(s, ".[")
	if end < 0 {
		return s, "", false, "", s != ""
	}
	name = s[:end]
	if name == "" {
		return "", "", false, "", false
	}
	if s[end] == '.' {
		return name, "", false, s[end+1:], true
	}
	close := matchingBracket(s, end)
	if close < 0 {
		return "", "", false, "", false
	}
	idx = s[end+1 : close]
	rest = s[close+1:]
	if rest != "" {
		if rest[0] != '.' {
			return "", "", false, "", false
		}
		rest = rest[1:]
	}
	return name, idx, true, rest, true
}

type resourceRef struct {
	addr     string // type.name
	index    string // unquoted instance key
	hasIndex bool
	attr     string // first attribute after the instance, if any
}

var notResources = map[string]bool{"data": true, "var": true, "local": true, "module": true, "each": true, "count": true, "path": true, "self": true, "terraform": true}

// parseResourceRef parses a reference to a managed resource, such as
// aws_s3_bucket.this[0].id or aws_sqs_queue.q["a"].url.
func parseResourceRef(ref string) (resourceRef, bool) {
	typ, rest, ok := strings.Cut(ref, ".")
	if !ok || notResources[typ] {
		return resourceRef{}, false
	}
	name, idx, hasIdx, after, ok := splitIndexed(rest)
	if !ok {
		return resourceRef{}, false
	}
	if hasIdx {
		if u, err := strconv.Unquote(idx); err == nil {
			idx = u
		} else if _, err := strconv.Atoi(idx); err != nil {
			return resourceRef{}, false // count.index or another expression
		}
	}
	attr, _, _ := strings.Cut(after, ".")
	if i := strings.Index(attr, "["); i >= 0 {
		attr = attr[:i]
	}
	return resourceRef{addr: typ + "." + name, index: idx, hasIndex: hasIdx, attr: attr}, true
}

func indexMatches(index any, r resourceRef) bool {
	if !r.hasIndex {
		return index == nil
	}
	switch v := index.(type) {
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64) == r.index
	case string:
		return v == r.index
	}
	return false
}

// creates reports whether the plan creates the resource (including a
// replacement).
func creates(rc ResourceChange) bool {
	for _, op := range rc.Change.Ops() {
		if op == OpCreate {
			return true
		}
	}
	return false
}
