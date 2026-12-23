// Command asplanned limits Terraform apply to the changes in the reviewed plan.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/tfplan"
	"github.com/geek0ps/asplanned/internal/verify"
)

var version = "dev"

const usage = `asplanned: Terraform applies exactly as planned.

Usage:
  asplanned policy [--region R] [--account ID] [--boundary ARN] [--tag KEY=VALUE] plan.json
      Print the session policy the plan needs. Use - to read stdin.

  asplanned exec --role ARN --plan plan.tfplan [--region R] [--duration 15m] [--boundary ARN] [--tag KEY=VALUE] [--github-oidc | --web-identity-token-file F] [--run-as USER | --allow-same-user] [--verify-events] [--dry-run] -- terraform apply plan.tfplan
      Assume ARN with session policies limited to the plan, run the command
      with only those credentials, and revoke them when it exits.

  asplanned exec --azure-client-id ID --azure-tenant-id T --azure-subscription S --plan plan.tfplan [--github-oidc | --web-identity-token-file F] [--wait 10m] [--dry-run] -- terraform apply plan.tfplan
      Azure (preview): grant the apply identity the plan's permissions for the
      run with temporary roles, then run the command as that identity. Its
      secret comes from ASPLANNED_AZURE_CLIENT_SECRET unless OIDC is used.

  asplanned types [--all]
      List resource types limited to exact ARNs (--all adds the actions-only types).
  asplanned version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "policy":
		err = cmdPolicy(os.Args[2:])
	case "exec":
		err = cmdExec(os.Args[2:])
	case "types":
		fmt.Println(strings.Join(awsmap.Supported(), "\n"))
		fmt.Println(strings.Join(azmap.Supported(), "\n"))
		if len(os.Args) > 2 && os.Args[2] == "--all" {
			fmt.Println(strings.Join(awsmap.SupportedActionsOnly(), "\n"))
		} else {
			fmt.Fprintf(os.Stderr, "(plus %d actions-only types; use --all to list them)\n", len(awsmap.SupportedActionsOnly()))
		}
	case "version":
		fmt.Println(versionString())
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "asplanned:", err)
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}

func cmdPolicy(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region the plan applies to")
	account := fs.String("account", "", "AWS account ID the plan applies to")
	partition := fs.String("partition", "aws", "AWS partition")
	boundary := fs.String("boundary", "", "permissions boundary policy ARN that every role the plan touches must have")
	tagFlag := fs.String("tag", "", "KEY=VALUE tag that resources without exact ARNs must carry; their writes are limited to resources with it")
	vpcs := fs.String("existing-vpcs", "", "comma-separated IDs of the VPCs that already exist in the region, or none; needed with --tag when the plan creates a VPC and manages its defaults")
	auditOff := fs.String("allow-audit-off", "", "comma-separated resource addresses allowed to stop or delete audit logging (CloudTrail, GuardDuty, Config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	allowAuditOff(*auditOff)
	if fs.NArg() != 1 {
		return errors.New("policy needs one plan JSON file (or -)")
	}
	if *region == "" || *account == "" {
		return errors.New("policy needs --region and --account")
	}
	var r io.Reader = os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	p, err := tfplan.Parse(r)
	if err != nil {
		return err
	}
	tag, err := parseTag(*tagFlag)
	if err != nil {
		return err
	}
	target := awsmap.Target{Partition: *partition, Region: *region, Account: *account, Boundary: *boundary, Tag: tag}
	if *vpcs != "" {
		target.VPCsListed = true
		if *vpcs != "none" {
			target.ExistingVPCs = strings.Split(*vpcs, ",")
		}
	}
	doc, _, err := build(p, target)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(doc)
	fmt.Println(string(b))
	if !awsmap.ExpectSensitive(p, target).Empty() {
		fmt.Fprintln(os.Stderr, "asplanned: warning: this plan has IAM users or groups, OIDC providers, KMS keys or audit logging. IAM can't limit everything these writes contain (policy documents, group members, audit settings), so this policy relies on the check `asplanned exec` runs after the apply. Using it without that check is not safe.")
	}
	if len(b) > policy.MaxInlineChars {
		parts, err := policy.Split(doc)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "asplanned: %d characters, over the %d-character inline limit; exec will use %d temporary managed policies\n", len(b), policy.MaxInlineChars, len(parts))
	}
	return nil
}

// execOpts are the AWS exec flags.
type execOpts struct {
	role, planFile, region, boundary, tag, tokenFile, auditOff string
	dryRun, githubOIDC, verifyEvents                           bool
	runAs                                                      runAsOpts
	duration                                                   time.Duration
	cmdArgs                                                    []string
}

func parseExecFlags(args []string) (execOpts, error) {
	var o execOpts
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.StringVar(&o.role, "role", "", "ARN of the apply role")
	fs.StringVar(&o.planFile, "plan", "", "saved plan file (from terraform plan -out)")
	fs.StringVar(&o.region, "region", os.Getenv("AWS_REGION"), "AWS region")
	fs.BoolVar(&o.dryRun, "dry-run", false, "print the session policy and stop")
	fs.StringVar(&o.boundary, "boundary", "", "permissions boundary policy ARN that every role the plan touches must have")
	fs.StringVar(&o.tag, "tag", "", "KEY=VALUE tag that resources without exact ARNs must carry; their writes are limited to resources with it")
	fs.StringVar(&o.tokenFile, "web-identity-token-file", "", "assume --role directly with the OIDC token in this file, instead of current AWS credentials")
	fs.BoolVar(&o.githubOIDC, "github-oidc", false, "assume --role directly with a GitHub Actions OIDC token (needs permissions: id-token: write)")
	fs.DurationVar(&o.duration, "duration", 15*time.Minute, "how long the scoped credentials last at most (15m to the role's maximum; 1h at most when assuming from another role). asplanned revokes them when Terraform exits")
	fs.StringVar(&o.auditOff, "allow-audit-off", "", "comma-separated resource addresses allowed to stop or delete audit logging (CloudTrail, GuardDuty, Config)")
	fs.BoolVar(&allowUnchecked, "allow-unchecked", false, "after the apply, only warn about IAM documents and audit settings that weren't known at plan time, instead of failing")
	addRunAsFlags(fs, &o.runAs)
	fs.BoolVar(&o.verifyEvents, "verify-events", false, "after the run, wait up to 15 minutes for the session's CloudTrail events and fail on writes outside the plan's session policy (needs cloudtrail:LookupEvents)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	o.cmdArgs = fs.Args()
	return o, nil
}

// assumer gets sessions of the apply role, the way the flags say.
func (o execOpts) assumer(runID string) runner.Assumer {
	switch {
	case o.githubOIDC:
		return runner.FromWebIdentity{Role: o.role, Region: o.region, RunID: runID, Token: runner.GitHubToken()}
	case o.tokenFile != "":
		return runner.FromWebIdentity{Role: o.role, Region: o.region, RunID: runID, Token: runner.FileToken(o.tokenFile)}
	}
	return runner.FromRole{Role: o.role, Region: o.region, RunID: runID}
}

// existingVPCs lists the region's VPCs with a session that can do nothing else.
func existingVPCs(ctx context.Context, region string, as runner.Assumer) ([]string, error) {
	creds, err := readOnly(ctx, as, "ec2:DescribeVpcs")
	if err != nil {
		return nil, fmt.Errorf("listing the VPCs that already exist: %w", err)
	}
	return runner.VPCs(ctx, region, creds)
}

// runAsOpts are the flags for running Terraform as another OS user.
type runAsOpts struct {
	user, pass string
	allowSame  bool
}

// addRunAsFlags adds --run-as, --run-as-env and --allow-same-user. --run-as
// defaults to ASPLANNED_RUN_AS, which the GitHub Action sets.
func addRunAsFlags(fs *flag.FlagSet, o *runAsOpts) {
	fs.StringVar(&o.user, "run-as", os.Getenv("ASPLANNED_RUN_AS"), "Linux: run Terraform as this OS user, through `sudo -n -u USER`, with only the scoped credentials and Terraform's settings (default $ASPLANNED_RUN_AS). Use a dedicated user with no login shell and no sudo: its processes are stopped before and after each run")
	fs.StringVar(&o.pass, "run-as-env", "", "comma-separated variables to pass on to the --run-as user as well, such as a TF_TOKEN_* a private registry needs (registry tokens and the HTTP backend login aren't passed on otherwise)")
	fs.BoolVar(&o.allowSame, "allow-same-user", false, "on Linux, run Terraform as asplanned's own user, even though a provider can then read asplanned's environment through /proc (OIDC token request variables, base credentials) and its credential files")
}

// sandbox returns the Sandbox for the flags, checked and locked for this
// run. Call unlock when the run ends.
func (o runAsOpts) sandbox(dryRun bool) (runner.Sandbox, func(), error) {
	sb := runner.Sandbox{User: o.user}
	if o.pass != "" {
		sb.Pass = strings.Split(o.pass, ",")
	}
	if dryRun {
		return sb, func() {}, nil
	}
	if err := checkSameUser(runtime.GOOS, o.user, o.allowSame); err != nil {
		return sb, nil, err
	}
	if err := sb.Check(); err != nil {
		return sb, nil, err
	}
	unlock, err := sb.Lock()
	return sb, unlock, err
}

// checkSameUser refuses to run Terraform as asplanned's own user on Linux:
// a provider could read asplanned's environment from /proc/PID/environ (with
// --github-oidc, ACTIONS_ID_TOKEN_REQUEST_*, enough to request its own token
// and assume the role without the session policy; otherwise the base
// credentials) and its files (~/.aws, ~/.azure).
func checkSameUser(goos, runAs string, allowSame bool) error {
	if goos == "linux" && runAs == "" && !allowSame {
		return errors.New("on Linux, exec needs --run-as USER: Terraform running as asplanned's own user could read asplanned's environment from /proc/PID/environ (OIDC token request variables, base credentials) and its credential files. Create a dedicated user (the GitHub Action and scripts/run-as-setup.sh do) or pass --allow-same-user to accept the risk")
	}
	return nil
}

// sessionDocs are the temporary managed policies for the scoped session.
// Every run uses managed policies, even when the policy would fit inline,
// because deleting them revokes the session.
//
// The revocation probe gets its own statement, first, so it lands in the
// first policy, which is deleted last. Every write statement is limited to
// the plan's region and the partition's global region (where IAM and other
// global services are called): the events check reads only those two
// regions, so writes anywhere else are refused instead of going unseen.
func sessionDocs(doc policy.Document, partition, region string) ([]policy.Document, error) {
	regions := []string{region}
	if g := globalRegion(partition); region != g {
		regions = append(regions, g)
	}
	d := policy.Document{Version: doc.Version}
	d.Statement = append(d.Statement, policy.Statement{Sid: "Probe", Effect: "Allow", Action: runner.ProbeAction, Resource: "*"})
	for _, st := range doc.Statement {
		if st.Sid != "Reads" {
			cond := map[string]map[string][]string{}
			for op, kv := range st.Condition {
				cond[op] = maps.Clone(kv)
			}
			if cond["StringEquals"] == nil {
				cond["StringEquals"] = map[string][]string{}
			}
			cond["StringEquals"]["aws:RequestedRegion"] = regions
			st.Condition = cond
		}
		d.Statement = append(d.Statement, st)
	}
	return policy.Split(d)
}

// globalRegion is where a partition's global services (IAM, STS's global
// endpoint, CloudFront, Route 53) are called and log to CloudTrail.
func globalRegion(partition string) string {
	switch partition {
	case "aws-cn":
		return "cn-north-1"
	case "aws-us-gov":
		return "us-gov-west-1"
	case "aws-iso":
		return "us-iso-east-1"
	case "aws-iso-b":
		return "us-isob-east-1"
	}
	return "us-east-1"
}

// revokeOnSignals returns a Revoker that calls del, revoking on Ctrl-C or
// SIGTERM after signalGrace whether or not the command has exited, or at
// once on a second signal. Call stop when the run no longer needs it.
func revokeOnSignals(del func(context.Context) error) (rv *runner.Revoker, stop func()) {
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	rv = runner.NewRevoker(del)
	stopWatch := rv.OnSignals(sig, signalGrace, func(m string) { fmt.Fprintln(os.Stderr, "asplanned:", m) })
	return rv, func() { stopWatch(); signal.Stop(sig) }
}

func cmdExec(args []string) error {
	if planIsAzure(args) {
		return cmdExecAzure(args)
	}
	o, err := parseExecFlags(args)
	if err != nil {
		return err
	}
	allowAuditOff(o.auditOff)
	cmdArgs := o.cmdArgs
	if o.duration < 15*time.Minute || o.duration > 12*time.Hour {
		return errors.New("--duration must be between 15m and 12h")
	}
	if o.role == "" || o.planFile == "" || o.region == "" {
		return errors.New("exec needs --role, --plan and --region (or AWS_REGION)")
	}
	if o.tokenFile != "" && o.githubOIDC {
		return errors.New("use --web-identity-token-file or --github-oidc, not both")
	}
	if len(cmdArgs) == 0 && !o.dryRun {
		return errors.New("exec needs a command after --, for example: -- terraform apply plan.tfplan")
	}
	partition, account, err := parseRoleARN(o.role)
	if err != nil {
		return err
	}
	sb, unlock, err := o.runAs.sandbox(o.dryRun)
	if err != nil {
		return err
	}
	defer unlock()

	tf := tfBinary(cmdArgs)
	js, err := sb.ShowJSON(tf, o.planFile, o.region)
	if err != nil {
		return err
	}
	p, err := tfplan.Parse(bytes.NewReader(js))
	if err != nil {
		return err
	}
	tag, err := parseTag(o.tag)
	if err != nil {
		return err
	}
	target := awsmap.Target{Partition: partition, Region: o.region, Account: account, Boundary: o.boundary, Tag: tag}
	ctx := context.Background()
	if awsmap.NeedsExistingVPCs(p, target) {
		if target.ExistingVPCs, err = existingVPCs(ctx, o.region, o.assumer(newRunID(string(js)))); err != nil {
			return err
		}
		target.VPCsListed = true
	}
	doc, res, err := build(p, target)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(doc)
	if o.dryRun {
		fmt.Println(string(b))
		return nil
	}
	if runner.MetadataReachable() {
		fmt.Fprintln(os.Stderr, "asplanned: warning: the EC2 instance metadata service is reachable. A malicious provider could use it to get the instance role's credentials. Block it for this job.")
	}
	runID := newRunID(string(b))
	as := o.assumer(runID)

	parts, err := sessionDocs(doc, partition, o.region)
	if err != nil {
		return err
	}
	docs := make([]any, len(parts))
	for i := range parts {
		docs[i] = parts[i]
	}
	fmt.Fprintf(os.Stderr, "asplanned: creating %d temporary managed session policies under %s (deleting them revokes the session)\n", len(parts), runner.ManagedPath)
	// Ctrl-C and SIGTERM go to Terraform too (same process group).
	// asplanned keeps running so it can revoke the credentials. It doesn't
	// wait for Terraform for long: if the runner kills asplanned before a
	// command that ignores signals has exited, the credentials must already
	// be revoked.
	tp, err := runner.CreateTempPolicies(ctx, as.Base, runID, docs)
	rv, stopWatch := revokeOnSignals(func(ctx context.Context) error {
		if err := tp.Delete(ctx); err != nil {
			return fmt.Errorf("revoking the scoped credentials failed, so they stay valid until they expire (at most %s): %w", o.duration, err)
		}
		return nil
	})
	defer stopWatch()
	defer func() {
		if err := rv.Revoke(); err != nil {
			fmt.Fprintln(os.Stderr, "asplanned: warning:", err)
		}
	}()
	if err != nil {
		return err
	}
	sessionStart := time.Now()
	creds, err := as.Scoped(ctx, "", tp.ARNs, o.duration)
	if err != nil {
		return err
	}
	if err := runner.WaitUsable(ctx, o.region, creds); err != nil {
		return err
	}
	sc, err := startSensitive(ctx, o.region, as, p, target)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "asplanned: running %q with credentials limited to the plan%s\n", strings.Join(cmdArgs, " "), map[bool]string{true: " as user " + sb.User}[sb.User != ""])
	runErr := sb.Run(cmdArgs, o.region, creds)

	// Revoke the session as soon as Terraform exits. The marker calls go
	// first, while the session still works, for --verify-events.
	marker := time.Now()
	if o.verifyEvents {
		if err := runner.Marker(ctx, o.region, creds); err != nil {
			fmt.Fprintln(os.Stderr, "asplanned: warning: marker call for --verify-events failed:", err)
		}
	}
	revErr := rv.Revoke()
	stopWatch()
	if revErr == nil {
		if took, err := runner.WaitRevoked(ctx, o.region, creds); err != nil {
			revErr = err
		} else {
			fmt.Fprintf(os.Stderr, "asplanned: deleted %d temporary policies; the scoped credentials were refused %s later\n", len(tp.ARNs), took.Round(time.Second))
		}
	}
	errs := []error{runErr, revErr, checkIAM(ctx, o.region, as, res.IAM), sc.finish(ctx)}
	if o.verifyEvents {
		errs = append(errs, checkEvents(ctx, partition, o.region, as, creds.AccessKeyID, sessionStart, marker, doc, verify.PlanIdentifiers(p)))
	}
	errs = append(errs, tp.Recheck(context.Background()))
	return errors.Join(errs...)
}

// signalGrace is how long Terraform gets to stop after Ctrl-C or SIGTERM
// before the credentials are revoked anyway. GitHub Actions sends SIGINT,
// then SIGTERM 7.5 seconds later, then SIGKILL 2.5 seconds after that.
const signalGrace = 5 * time.Second

// checkIAM compares IAM roles and policies with the plan after the apply.
// It runs even if the apply failed part way.
// The scoped credentials are revoked by then, so it reads IAM with a
// read-only session of its own.
func checkIAM(ctx context.Context, region string, as runner.Assumer, e awsmap.IAMExpect) error {
	if len(e.Roles)+len(e.Inline)+len(e.Policies)+len(e.AttachedARNs) == 0 {
		return nil
	}
	creds, err := readOnly(ctx, as, "iam:Get*", "iam:List*")
	if err != nil {
		return fmt.Errorf("post-apply IAM check couldn't run, so treat the apply as unchecked: %w", err)
	}
	c, err := runner.IAMClient(ctx, region, creds)
	if err != nil {
		return err
	}
	r, err := verify.IAM(ctx, c, e)
	if err != nil {
		return fmt.Errorf("post-apply IAM check couldn't finish: %w", err)
	}
	for _, u := range r.Unchecked {
		fmt.Fprintf(os.Stderr, "asplanned: warning: couldn't check %s (not known at plan time)\n", u)
	}
	if len(r.Mismatches) > 0 {
		return fmt.Errorf("post-apply IAM check: AWS doesn't match the plan. The provider may have added access. Check CloudTrail and fix these now:\n  - %s", strings.Join(r.Mismatches, "\n  - "))
	}
	fmt.Fprintf(os.Stderr, "asplanned: post-apply IAM check passed (%d roles and policies match the plan)\n", r.Checked)
	return nil
}

// build maps the plan and returns the policy document. Any problem is an
// error: asplanned fails closed. It prints which tier each resource got.
func build(p *tfplan.Plan, t awsmap.Target) (policy.Document, awsmap.Result, error) {
	res := awsmap.Map(p, t)
	if len(res.Problems) > 0 {
		var b strings.Builder
		b.WriteString("can't scope this plan:")
		for _, pr := range res.Problems {
			b.WriteString("\n  - " + pr.String())
		}
		return policy.Document{}, res, errors.New(b.String())
	}
	var exact, tagged, loose []string
	for addr, tier := range res.Tiers {
		switch tier {
		case awsmap.TierExact:
			exact = append(exact, addr)
		case awsmap.TierTagged:
			tagged = append(tagged, addr)
		default:
			loose = append(loose, addr)
		}
	}
	sort.Strings(tagged)
	sort.Strings(loose)
	fmt.Fprintf(os.Stderr, "asplanned: %d resources limited to exact ARNs, %d by tag, %d to actions only\n", len(exact), len(tagged), len(loose))
	for _, a := range tagged {
		fmt.Fprintf(os.Stderr, "  by tag (only resources with the tag, where AWS supports it): %s\n", a)
	}
	for _, a := range loose {
		fmt.Fprintf(os.Stderr, "  actions only (any resource of this kind): %s\n", a)
	}
	for _, n := range res.Notes {
		fmt.Fprintf(os.Stderr, "  note: %s\n", n)
	}
	return policy.Build(res.Grants, res.Reads), res, nil
}

// parseRoleARN returns the partition and account from arn:PARTITION:iam::ACCOUNT:role/NAME.
func parseRoleARN(a string) (string, string, error) {
	parts := strings.SplitN(a, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !strings.HasPrefix(parts[5], "role/") {
		return "", "", fmt.Errorf("--role %q is not an IAM role ARN", a)
	}
	return parts[1], parts[4], nil
}

// versionString is the version set at build time, or the module version when
// installed with go install.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// parseTag reads --tag KEY=VALUE.
func parseTag(s string) (awsmap.Tag, error) {
	if s == "" {
		return awsmap.Tag{}, nil
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" || v == "" {
		return awsmap.Tag{}, fmt.Errorf("--tag must be KEY=VALUE, got %q", s)
	}
	return awsmap.Tag{Key: k, Value: v}, nil
}

// tfBinary is the Terraform or OpenTofu binary the command runs, used to read
// the plan too. It also recognises versioned names, such as terraform1.9.0 in
// Atlantis.
func tfBinary(cmdArgs []string) string {
	if len(cmdArgs) > 0 {
		if b := strings.TrimSuffix(filepath.Base(cmdArgs[0]), ".exe"); strings.HasPrefix(b, "terraform") || strings.HasPrefix(b, "tofu") {
			return cmdArgs[0]
		}
	}
	return "terraform"
}

// newRunID names one run's temporary policies or roles.
func newRunID(seed string) string {
	sum := sha256.Sum256([]byte(seed + time.Now().String()))
	return hex.EncodeToString(sum[:5])
}

// githubAzureToken is a GitHub Actions OIDC token for Microsoft Entra
// workload identity federation.
func githubAzureToken(ctx context.Context) (string, error) {
	return runner.GitHubTokenFor("api://AzureADTokenExchange")(ctx)
}
