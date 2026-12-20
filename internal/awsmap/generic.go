package awsmap

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// The generic mapper narrows the grants of resource types asplanned has no
// hand-written mapper for. pike says which actions a type needs; AWS's
// Service Authorization Reference says which resource types each action acts
// on and what their ARNs look like, for example
// arn:${Partition}:ec2:${Region}:${Account}:route-table/${RouteTableId}.
// asplanned fills those formats from the plan: the resource's own arn, id or
// name, or a related attribute such as route_table_id or topic_arn.
//
// It only ever replaces a resource in an existing grant with a subset of it:
// "*" becomes the ARNs of the resource types the action acts on (exact where
// known, otherwise that type in this account and region), and a type's ARN
// pattern becomes the exact ARNs that match it. Conditions are kept. So a
// wrong guess can only make the apply fail with AccessDenied; it can never
// allow more than the actions-only or tagged grant it replaces.

// genericNarrowing turns the generic mapper on; tests turn it off to compare
// with the grants it narrows.
var genericNarrowing = true

// maxGenericTypes is the most resource types an action may list for its "*"
// to be narrowed; beyond it the policy would grow more than it gains.
const maxGenericTypes = 8

// narrow returns gs with resources narrowed for this resource change, and
// whether every action ended up on exact ARNs only.
func (c ctx) narrow(gs []Grant, writes []string) ([]Grant, bool) {
	sarTable()
	touched := map[string]bool{}
	for _, a := range writes {
		info, ok := sar.Actions[strings.ToLower(a)]
		if !ok || info.Tagging {
			continue
		}
		for _, r := range info.Resources {
			touched[r] = true
		}
	}
	own := ownType(c.rc.Type, touched)
	known := map[string][]string{}
	var fill func(typ string) []string
	fill = func(typ string) []string {
		if v, ok := known[typ]; ok {
			return v
		}
		v := c.fillType(typ, typ == own)
		known[typ] = v
		return v
	}

	allExact := len(gs) > 0
	var out []Grant
	for _, g := range gs {
		for _, a := range g.Actions {
			info, ok := sar.Actions[strings.ToLower(a)]
			types := info.Resources
			if info.Tagging && len(touched) > 0 {
				var keep []string
				for _, r := range types {
					if touched[r] {
						keep = append(keep, r)
					}
				}
				types = keep
			}
			// The reference sometimes leaves out the type an action is named
			// after (it lists logs:DeleteDeliverySource on delivery-destination
			// only), so add the resource's own type when the action names it.
			if ok && own != "" && namesType(a, own) && !slices.Contains(types, own) {
				types = append(append([]string(nil), types...), own)
			}
			if !ok || len(types) == 0 || len(types) > maxGenericTypes {
				out = append(out, Grant{Actions: []string{a}, Resources: g.Resources, Condition: g.Condition})
				allExact = false
				continue
			}
			seen := map[string]bool{}
			var res []string
			add := func(s string) {
				if !seen[s] {
					seen[s] = true
					res = append(res, s)
				}
			}
			exact := true
			for _, r := range g.Resources {
				matched := false
				for _, typ := range types {
					arns := fill(typ)
					for _, f := range sar.Resources[typ].ARNs {
						p := pattern(f, c.t)
						if r != "*" && r != p {
							continue
						}
						matched = true
						if len(arns) == 0 {
							add(p)
							exact = false
							continue
						}
						for _, x := range arns {
							if globMatch(p, x) {
								add(x)
							}
						}
					}
				}
				if !matched {
					add(r) // not a pattern of these types: leave it alone
					exact = false
				}
			}
			if len(res) == 0 {
				out = append(out, Grant{Actions: []string{a}, Resources: g.Resources, Condition: g.Condition})
				allExact = false
				continue
			}
			sort.Strings(res)
			out = append(out, Grant{Actions: []string{a}, Resources: res, Condition: g.Condition})
			allExact = allExact && exact
		}
	}
	return out, allExact
}

// ownType picks the reference resource type that is the Terraform type
// itself (ec2:route-table for aws_route_table and aws_default_route_table),
// not a parent it acts on. "" if none fits.
func ownType(tfType string, touched map[string]bool) string {
	n := strings.ReplaceAll(strings.TrimPrefix(tfType, "aws_"), "_", "")
	best := ""
	for typ := range touched {
		_, name, _ := strings.Cut(typ, ":")
		s := strings.ReplaceAll(name, "-", "")
		if s == "" {
			continue
		}
		if (strings.HasSuffix(n, s) || (len(n) >= 4 && strings.HasSuffix(s, n))) && (len(s) > len(best) || (len(s) == len(best) && typ < best)) {
			best = typ
		}
	}
	if best == "" {
		return ""
	}
	for typ := range touched {
		_, name, _ := strings.Cut(typ, ":")
		if strings.ReplaceAll(name, "-", "") == strings.ReplaceAll(strings.SplitN(best, ":", 2)[1], "-", "") && typ != best {
			return "" // two services with the same name: don't guess
		}
	}
	return best
}

// fillType returns the ARNs of resource type typ that this change acts on,
// worked out from the plan, or nil.
func (c ctx) fillType(typ string, own bool) []string {
	res, ok := sar.Resources[typ]
	if !ok {
		return nil
	}
	_, name, _ := strings.Cut(typ, ":")
	snakeType := strings.ReplaceAll(name, "-", "_")
	for _, f := range res.ARNs {
		re := templateRegexp(f, c.t)
		// A full ARN in the plan: the resource's own arn, or topic_arn,
		// role_arn and so on for a related resource.
		arnKeys := []string{snakeType + "_arn"}
		if own {
			arnKeys = []string{"arn"}
		}
		for _, k := range arnKeys {
			if v, ok := c.lookup(k); ok && re.MatchString(v) {
				return []string{v}
			}
		}
		if v, ok := c.fillFormat(f, own, snakeType); ok && re.MatchString(v) {
			return []string{v}
		}
	}
	return nil
}

func (c ctx) lookup(key string) (string, bool) {
	v, ok := c.resolve(key)
	if !ok || policySafe(key, v) != nil {
		return "", false
	}
	return v, true
}

// fillFormat fills an ARN format's placeholders from the plan.
func (c ctx) fillFormat(f string, own bool, snakeType string) (string, bool) {
	ok := true
	out := arnVar.ReplaceAllStringFunc(f, func(m string) string {
		ph := m[2 : len(m)-1]
		switch ph {
		case "Partition":
			return c.t.Partition
		case "Region":
			return c.t.Region
		case "Account":
			return c.t.Account
		}
		for _, k := range placeholderKeys(ph, own, snakeType) {
			if v, found := c.lookup(k); found && placeholderValueOK(ph, v) {
				return v
			}
		}
		ok = false
		return ""
	})
	return out, ok
}

// placeholderKeys lists the plan attributes that may hold a placeholder's
// value: RouteTableId is route_table_id; for the resource itself also id,
// and for a name, name or the bare noun (BucketName: bucket).
func placeholderKeys(ph string, own bool, snakeType string) []string {
	snake := toSnake(ph)
	var keys []string
	if own {
		keys = append(keys, snake)
		switch {
		case strings.HasSuffix(ph, "Name"):
			keys = append(keys, strings.TrimSuffix(snake, "_name"), "name")
		case strings.HasSuffix(ph, "Id"):
			keys = append(keys, "id")
		}
		return keys
	}
	// A related resource: only attributes named after it, never this
	// resource's own name or id.
	if snake != "id" && snake != "resource_id" && snake != "name" && snake != "resource_name" {
		keys = append(keys, snake)
	}
	switch {
	case strings.HasSuffix(ph, "Id"):
		keys = append(keys, snakeType+"_id")
	case strings.HasSuffix(ph, "Name"):
		keys = append(keys, snakeType+"_name")
	}
	return keys
}

var idValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// placeholderValueOK refuses values that can't be what the placeholder
// holds, such as Terraform's composite ids (sg-1_ingress_tcp_443...).
func placeholderValueOK(ph, v string) bool {
	if v == "" {
		return false
	}
	if strings.HasSuffix(ph, "Id") {
		return idValue.MatchString(v)
	}
	return !strings.ContainsAny(v, "*?") && !strings.Contains(v, "${")
}

func toSnake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// templateRegexp matches ARNs of a format in this partition, region and
// account (where the format has them).
func templateRegexp(f string, t Target) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	last := 0
	for _, loc := range arnVar.FindAllStringIndex(f, -1) {
		b.WriteString(regexp.QuoteMeta(f[last:loc[0]]))
		switch f[loc[0]:loc[1]] {
		case "${Partition}":
			b.WriteString(regexp.QuoteMeta(t.Partition))
		case "${Region}":
			b.WriteString(regexp.QuoteMeta(t.Region))
		case "${Account}":
			b.WriteString(regexp.QuoteMeta(t.Account))
		default:
			b.WriteString(`[^*?]+`)
		}
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(f[last:]))
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// globMatch reports whether IAM's pattern p (with * wildcards) matches s.
func globMatch(p, s string) bool {
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// genericARN builds the ARN of a resource created in the plan from its own
// known values, for following references to .arn of types without an
// arnBuilder.
func genericARN(m tfplan.ResourceChange, t Target) (string, bool) {
	if strings.HasPrefix(m.Type, "aws_default_") {
		return "", false
	}
	e, ok := pikeTable()[m.Type]
	if !ok {
		return "", false
	}
	sarTable()
	touched := map[string]bool{}
	for _, a := range e.Apply {
		if info, ok := sar.Actions[strings.ToLower(a)]; ok && !info.Tagging && !IsRead(a) {
			for _, r := range info.Resources {
				touched[r] = true
			}
		}
	}
	own := ownType(m.Type, touched)
	if own == "" {
		return "", false
	}
	for _, f := range sar.Resources[own].ARNs {
		ok := true
		v := arnVar.ReplaceAllStringFunc(f, func(x string) string {
			ph := x[2 : len(x)-1]
			switch ph {
			case "Partition":
				return t.Partition
			case "Region":
				return t.Region
			case "Account":
				return t.Account
			}
			for _, k := range placeholderKeys(ph, true, "") {
				if s, found := m.Value(tfplan.OpCreate, k); found && placeholderValueOK(ph, s) {
					return s
				}
			}
			ok = false
			return ""
		})
		if ok {
			return v, true
		}
	}
	return "", false
}

// namesType reports whether an action's name is a verb followed by the
// resource type's name: logs:DeleteDeliverySource and logs:delivery-source.
func namesType(action, typ string) bool {
	_, verb, _ := strings.Cut(action, ":")
	_, name, _ := strings.Cut(typ, ":")
	noun := strings.ReplaceAll(name, "-", "")
	v := strings.ToLower(verb)
	return len(noun) >= 3 && strings.HasSuffix(v, noun) && len(v) > len(noun)
}

// withTagging adds the service's tag and untag actions on the resource's own
// type when the resource has tags and pike's data has none for it (it lists
// none for aws_cloudwatch_log_delivery_source, for example).
func withTagging(rc tfplan.ResourceChange, op tfplan.Op, acts []string) []string {
	if op == tfplan.OpDelete {
		return acts
	}
	tags, taggable, unknown := tagsAll(rc, op)
	if !taggable || (!unknown && len(tags) == 0 && op == tfplan.OpCreate) {
		return acts
	}
	sarTable()
	touched := map[string]bool{}
	for _, a := range acts {
		if info, ok := sar.Actions[strings.ToLower(a)]; ok {
			if info.Tagging {
				return acts // pike already has them
			}
			if !IsRead(a) {
				for _, r := range info.Resources {
					touched[r] = true
				}
			}
		}
	}
	own := ownType(rc.Type, touched)
	if own == "" {
		return acts
	}
	svc, _, _ := strings.Cut(own, ":")
	var add []string
	for name, info := range sar.Actions {
		if !info.Tagging || !strings.HasPrefix(name, svc+":") || !slices.Contains(info.Resources, own) {
			continue
		}
		_, verb, _ := strings.Cut(name, ":")
		for _, v := range []string{"tagresource", "untagresource", "createtags", "deletetags", "addtags", "removetags", "addtagstoresource", "removetagsfromresource"} {
			if verb == v {
				add = append(add, sarName(name))
			}
		}
	}
	sort.Strings(add)
	return append(acts, add...)
}

// sarName returns an action's name as the reference spells it (the table is
// indexed in lower case).
func sarName(lower string) string {
	if n, ok := sarCase[lower]; ok {
		return n
	}
	return lower
}
