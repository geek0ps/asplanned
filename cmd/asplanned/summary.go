package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/geek0ps/asplanned/internal/policy"
)

// printSummary writes the policy for a person to read.
func printSummary(w io.Writer, doc policy.Document) {
	var writes, state []policy.Statement
	var reads []string
	for _, s := range doc.Statement {
		switch {
		case s.Sid == "Reads":
			reads = append(reads, strs(s.Action)...)
		case strings.HasPrefix(s.Sid, stateSid):
			state = append(state, s)
		default:
			writes = append(writes, s)
		}
	}
	section := func(title string, sts []policy.Statement) {
		fmt.Fprintf(w, "%s\n", title)
		for _, s := range sts {
			fmt.Fprintln(w)
			for _, r := range strs(s.Resource) {
				if r == "*" {
					r = "* (any resource)"
				}
				fmt.Fprintf(w, "  %s\n", r)
			}
			wrap(w, "      ", strs(s.Action))
			for _, op := range slices.Sorted(maps.Keys(s.Condition)) {
				for _, k := range slices.Sorted(maps.Keys(s.Condition[op])) {
					v := strings.Join(s.Condition[op][k], " or ")
					switch {
					case strings.HasSuffix(op, "StringEquals"):
						fmt.Fprintf(w, "      only if %s is %s\n", k, v)
					case op == "Null" && v == "false":
						fmt.Fprintf(w, "      only if %s is set\n", k)
					default:
						fmt.Fprintf(w, "      only if %s %s %s\n", k, op, v)
					}
				}
			}
		}
		fmt.Fprintln(w)
	}
	if len(writes) == 0 {
		fmt.Fprint(w, "This plan needs no write permissions.\n\n")
	} else {
		section("The apply may make these changes:", writes)
	}
	if len(state) > 0 {
		section("Terraform may use its state:", state)
	}
	fmt.Fprint(w, "It may read, on any resource:\n\n")
	wrap(w, "      ", reads)
	fmt.Fprint(w, "\nEverything else is denied. For the IAM policy, add --json.\n")
}

func strs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	}
	return nil
}

// wrap writes a comma-separated list in lines of up to 96 characters.
func wrap(w io.Writer, indent string, items []string) {
	line := indent
	for i, it := range items {
		if i < len(items)-1 {
			it += ","
		}
		if len(line)+1+len(it) > 96 && line != indent {
			fmt.Fprintln(w, line)
			line = indent
		}
		if line != indent {
			line += " "
		}
		line += it
	}
	fmt.Fprintln(w, line)
}
