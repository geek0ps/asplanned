package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// configName is the settings file asplanned reads from the current directory.
const configName = "asplanned.toml"

// configKeys are the flags the file may set. Flags that accept a risk, or
// that say how to get credentials or which OS user to run as, aren't here on
// purpose: they must be visible where the command is run.
var configKeys = []string{"role", "region", "tag", "boundary", "duration", "tool",
	"state", "state-region", "state-lock-table", "state-kms-key"}

// parseConfig reads KEY = "VALUE" lines, a small part of TOML. Anything else
// is an error, so a mistyped setting never goes unnoticed.
func parseConfig(name, text string) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("%s:%d: %s", name, i+1, why) }
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok {
			return nil, bad(`expected key = "value"`)
		}
		known := false
		for _, c := range configKeys {
			known = known || c == k
		}
		if !known {
			return nil, bad(fmt.Sprintf("unknown setting %q; use %s", k, strings.Join(configKeys, ", ")))
		}
		if _, dup := out[k]; dup {
			return nil, bad(k + " is set twice")
		}
		q, err := strconv.QuotedPrefix(v)
		if err != nil || q[0] != '"' {
			return nil, bad(`the value must be in double quotes`)
		}
		if rest := strings.TrimSpace(v[len(q):]); rest != "" && rest[0] != '#' {
			return nil, bad("unexpected text after the value")
		}
		s, err := strconv.Unquote(q)
		if err != nil || s == "" {
			return nil, bad("the value is empty or not a valid string")
		}
		out[k] = s
	}
	return out, nil
}

// applyConfig fills the flags that weren't given from the settings file: the
// one named with --config, else asplanned.toml in the current directory if
// there is one. runAs is the user Terraform runs as; a file that user could
// change is refused.
func applyConfig(fset *flag.FlagSet, path, runAs string) error {
	named := path != ""
	if !named {
		path = configName
	}
	b, err := readSmall(path)
	if !named && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the settings file: %w", err)
	}
	if runAs != "" {
		if err := checkNotWritable(path, runAs); err != nil {
			return err
		}
	}
	vals, err := parseConfig(path, string(b))
	if err != nil {
		return err
	}
	given := map[string]bool{}
	fset.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var used []string
	for _, k := range configKeys {
		v, ok := vals[k]
		if !ok || given[k] || fset.Lookup(k) == nil {
			continue
		}
		if err := fset.Set(k, v); err != nil {
			return fmt.Errorf("%s: %s: %w", path, k, err)
		}
		used = append(used, k)
	}
	if len(used) > 0 {
		fmt.Fprintf(os.Stderr, "asplanned: using %s from %s\n", strings.Join(used, ", "), path)
	}
	return nil
}

// checkNotWritable refuses a settings file the run-as user could have
// changed, for example from a provider that `terraform plan` started: it
// could point the run at another role or state, or drop the boundary.
func checkNotWritable(path, name string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return fmt.Errorf("--run-as %s: %w", name, err)
	}
	gids, err := u.GroupIds()
	if err != nil {
		return err
	}
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if p, err = filepath.Abs(p); err != nil {
		return err
	}
	for q := p; ; q = filepath.Dir(q) {
		fi, err := os.Stat(q)
		if err != nil {
			return err
		}
		if canChange(fi, u.Uid, gids) {
			return fmt.Errorf("%s could have been changed by %s, the user Terraform runs as (it can write to %s). Keep the settings file somewhere else and pass it with --config", path, name, q)
		}
		if q == filepath.Dir(q) {
			return nil
		}
	}
}

// parseAnywhere parses flags before and after the positional arguments, and
// stops at "--". It returns the positional arguments.
func parseAnywhere(fset *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		before := len(args)
		if err := fset.Parse(args); err != nil {
			return nil, err
		}
		rest := fset.Args()
		if n := before - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
