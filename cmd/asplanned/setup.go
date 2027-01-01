package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"text/template"
	"time"
)

// setupOpts are the setup flags.
type setupOpts struct {
	github, branch, environment, subject, principal string
	name, region                                    string
	planOnPR, existingOIDC                          bool
	state                                           *stateFlags
}

// Everything that goes into the printed Terraform is checked against these,
// so a value can't add configuration of its own.
var (
	githubRepo   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(@[0-9]+/[A-Za-z0-9_.-]+@[0-9]+|/[A-Za-z0-9_.-]+)$`)
	gitRef       = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	envName      = regexp.MustCompile(`^[A-Za-z0-9_. -]+$`)
	oidcSubject  = regexp.MustCompile(`^repo:[A-Za-z0-9_.@/-]+(:[A-Za-z0-9_.@/ -]+)+$`)
	setupName    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	principalARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$`)
)

func cmdSetup(args []string) error {
	var o setupOpts
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.StringVar(&o.github, "github", "", "OWNER/REPO, or OWNER@ID/REPO@ID, whose GitHub Actions jobs apply")
	fs.StringVar(&o.branch, "branch", "", "with --github: the branch that may apply (default main)")
	fs.StringVar(&o.environment, "environment", "", "with --github: the GitHub environment that may apply, instead of a branch")
	fs.StringVar(&o.subject, "subject", "", "with --github: the exact OIDC subject that may apply, if yours has another format")
	fs.BoolVar(&o.planOnPR, "plan-on-pull-requests", false, "with --github: also let the repository's pull requests use the read-only plan role")
	fs.BoolVar(&o.existingOIDC, "existing-oidc-provider", false, "with --github: the account already has GitHub's OIDC provider, so don't create it")
	fs.StringVar(&o.principal, "principal", "", "ARN of the IAM role or user that runs asplanned, when it isn't GitHub Actions")
	fs.StringVar(&o.name, "name", "asplanned", "start of the names of the roles and policies")
	fs.StringVar(&o.region, "region", os.Getenv("AWS_REGION"), "AWS region of your applies")
	o.state = addStateFlags(fs)
	pos, err := parseAnywhere(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("setup takes no arguments, got %q", pos[0])
	}
	if o.github != "" && o.subject == "" && githubRepo.MatchString(o.github) && !strings.Contains(o.github, "@") {
		repo := o.github
		if o.github, err = githubPrefix(repo, ghSubject); err != nil {
			return err
		}
	}
	if err := writeSetup(os.Stdout, o); err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, `asplanned: this changed nothing. Next:
  1. Save the output as a new Terraform configuration and read it.
  2. Apply it once with your own admin credentials. It asks which policies
     the apply role gets: the most any apply may do.
  3. Save the output "asplanned_toml" as `+configName+` next to your Terraform code:
       terraform output -raw asplanned_toml > `+configName+`
`)
	return nil
}

// ghSubject asks GitHub, through the gh command, how the repository's OIDC
// subjects start. Only gh has the user's sign-in, which private repositories
// need.
func ghSubject(repo string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "gh", "api", "--hostname", "github.com", "repos/"+repo+"/actions/oidc/customization/sub").Output()
}

var ownerRepoIDs = regexp.MustCompile(`@[0-9]+`)

// githubPrefix returns the repository as its OIDC subjects name it. Newer
// repositories send numeric IDs (OWNER@ID/REPO@ID) so that someone who takes
// over an old name can't use its roles. A trust policy with the other format
// never matches.
func githubPrefix(repo string, lookup func(string) ([]byte, error)) (string, error) {
	b, err := lookup(repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, `asplanned: warning: couldn't ask GitHub for the subject format of %s (is gh installed and signed in?).
  This trusts subjects that start with "repo:%s:". Newer repositories send numeric IDs
  instead, and AWS then refuses the token. Check sub_claim_prefix in:
    gh api repos/%s/actions/oidc/customization/sub
  and if it has IDs, run setup again with --github OWNER@ID/REPO@ID.
`, repo, repo, repo)
		return repo, nil
	}
	var c struct {
		UseDefault *bool  `json:"use_default"`
		Prefix     string `json:"sub_claim_prefix"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return "", fmt.Errorf("reading the subject format of %s: %w", repo, err)
	}
	if c.UseDefault != nil && !*c.UseDefault {
		return "", fmt.Errorf("%s has a custom OIDC subject format. Pass the exact subject its jobs send with --subject", repo)
	}
	if c.Prefix == "" {
		return repo, nil
	}
	got := strings.TrimPrefix(c.Prefix, "repo:")
	if !githubRepo.MatchString(got) || !strings.EqualFold(ownerRepoIDs.ReplaceAllString(got, ""), repo) {
		return "", fmt.Errorf("GitHub says the subjects of %s start with %q. If the repository was renamed, use its new name", repo, c.Prefix)
	}
	return got, nil
}

type setupData struct {
	Name, Region, Subject, Principal string
	PlanOnPR                         string // the subject, if allowed
	ExistingOIDC                     bool
	State                            *stateLoc
	StateURL                         string
}

func writeSetup(w io.Writer, o setupOpts) error {
	if (o.github == "") == (o.principal == "") {
		return errors.New("setup needs --github OWNER/REPO, or --principal ARN for anything else that runs asplanned")
	}
	if !regionName.MatchString(o.region) {
		return errors.New("setup needs --region, such as eu-west-1")
	}
	if !setupName.MatchString(o.name) {
		return errors.New("--name is up to 40 lowercase letters, digits and hyphens, starting with a letter")
	}
	d := setupData{Name: o.name, Region: o.region, Principal: o.principal, ExistingOIDC: o.existingOIDC}
	if o.principal != "" {
		if o.branch != "" || o.environment != "" || o.subject != "" || o.planOnPR || o.existingOIDC {
			return errors.New("--branch, --environment, --subject, --plan-on-pull-requests and --existing-oidc-provider go with --github")
		}
		if !principalARN.MatchString(o.principal) {
			return errors.New("--principal must be the ARN of one IAM role or user")
		}
	} else {
		if !githubRepo.MatchString(o.github) {
			return errors.New("--github must be OWNER/REPO or OWNER@ID/REPO@ID")
		}
		n := 0
		for _, v := range []string{o.branch, o.environment, o.subject} {
			if v != "" {
				n++
			}
		}
		if n > 1 {
			return errors.New("use only one of --branch, --environment and --subject")
		}
		switch {
		case o.subject != "":
			if !oidcSubject.MatchString(o.subject) {
				return errors.New("--subject must be one exact subject starting with repo:, with no wildcards")
			}
			d.Subject = o.subject
		case o.environment != "":
			if !envName.MatchString(o.environment) {
				return errors.New("--environment has characters asplanned doesn't accept")
			}
			d.Subject = "repo:" + o.github + ":environment:" + o.environment
		default:
			if o.branch == "" {
				o.branch = "main"
			}
			if !gitRef.MatchString(o.branch) {
				return errors.New("--branch has characters asplanned doesn't accept")
			}
			d.Subject = "repo:" + o.github + ":ref:refs/heads/" + o.branch
		}
		if o.planOnPR {
			if o.subject != "" {
				return errors.New("--plan-on-pull-requests needs --branch or --environment, not --subject")
			}
			d.PlanOnPR = "repo:" + o.github + ":pull_request"
		}
	}
	var err error
	if d.State, err = parseState(*o.state, o.region); err != nil {
		return err
	}
	if d.State != nil {
		d.StateURL = "s3://" + d.State.bucket + "/" + d.State.key
	}
	var b strings.Builder
	if err := setupTmpl.Execute(&b, d); err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// For the template, which reads only exported names.
func (s *stateLoc) Bucket() string    { return s.bucket }
func (s *stateLoc) Key() string       { return s.key }
func (s *stateLoc) Region() string    { return s.region }
func (s *stateLoc) LockTable() string { return s.lockTable }
func (s *stateLoc) KMSKey() string    { return s.kmsKey }

var setupTmpl = template.Must(template.New("setup").Funcs(template.FuncMap{"q": hclString}).Parse(`# The AWS identities asplanned needs, printed by "asplanned setup".
# Read this before you apply it. It creates IAM roles and policies.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = {{q .Region}}
}

variable "apply_policy_arns" {
  type        = list(string)
  description = "Managed policies for the apply role: the most any apply may do. asplanned limits each run to its plan, but anything that can assume the role without asplanned gets all of this."
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
{{if .Subject}}
{{if .ExistingOIDC}}data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}
{{else}}# An account can have only one of these. If yours has it already, run
# "asplanned setup" again with --existing-oidc-provider.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}
{{end}}
locals {
  oidc_provider_arn = {{if .ExistingOIDC}}data.{{end}}aws_iam_openid_connect_provider.github.arn
}

# Only this exact GitHub subject may apply.
data "aws_iam_policy_document" "apply_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [{{q .Subject}}]
    }
  }
}

data "aws_iam_policy_document" "plan_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [{{q .Subject}}{{if .PlanOnPR}}, {{q .PlanOnPR}}{{end}}]
    }
  }
}
{{else}}
data "aws_iam_policy_document" "apply_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [{{q .Principal}}]
    }
  }
}
{{end}}
# --- The apply role --------------------------------------------------------

resource "aws_iam_role" "apply" {
  name                 = {{q (print .Name "-apply")}}
  assume_role_policy   = data.aws_iam_policy_document.apply_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "apply" {
  for_each   = toset(var.apply_policy_arns)
  role       = aws_iam_role.apply.name
  policy_arn = each.value
}

data "aws_iam_policy_document" "apply" {
  # asplanned's own checks.
  statement {
    actions   = ["iam:Get*", "iam:List*", "ec2:DescribeVpcs"]
    resources = ["*"]
  }
{{if .Subject}}  # The temporary policies that limit each run, deleted when it ends.
  statement {
    actions   = ["iam:CreatePolicy", "iam:TagPolicy", "iam:DeletePolicy"]
    resources = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/asplanned/*"]
  }
{{end}}{{if .State}}  # The Terraform state.
{{template "state" .State}}{{end}}}

resource "aws_iam_role_policy" "apply" {
  name   = "asplanned"
  role   = aws_iam_role.apply.name
  policy = data.aws_iam_policy_document.apply.json
}
{{if .Subject}}
# --- The plan role ---------------------------------------------------------
#
# For terraform plan. Providers run with it before anyone has read the plan,
# so it can only read{{if .State}}, and lock the state{{end}}. ReadOnlyAccess can read data too, such as
# S3 objects and SSM parameters. Use a narrower policy if that matters.

resource "aws_iam_role" "plan" {
  name                 = {{q (print .Name "-plan")}}
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"
}
{{if .State}}
data "aws_iam_policy_document" "plan" {
{{template "planstate" .State}}}

resource "aws_iam_role_policy" "plan" {
  name   = "terraform-state-lock"
  role   = aws_iam_role.plan.name
  policy = data.aws_iam_policy_document.plan.json
}
{{end}}{{else}}
# --- What {{.Principal}} needs to run asplanned
#
# Attach the policy to it.

data "aws_iam_policy_document" "runner" {
  statement {
    actions   = ["iam:CreatePolicy", "iam:TagPolicy", "iam:DeletePolicy"]
    resources = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/asplanned/*"]
  }
  statement {
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.apply.arn]
  }
}

resource "aws_iam_policy" "runner" {
  name   = {{q (print .Name "-runner")}}
  policy = data.aws_iam_policy_document.runner.json
}

output "runner_policy_arn" {
  value = aws_iam_policy.runner.arn
}
{{end}}
output "asplanned_toml" {
  description = "Save this as asplanned.toml next to your Terraform code."
  value       = <<-EOT
    role   = "${aws_iam_role.apply.arn}"
    region = {{q .Region}}
{{- if .State}}
    state  = {{q .StateURL}}
{{- if ne .State.Region .Region}}
    state-region = {{q .State.Region}}
{{- end}}{{if .State.LockTable}}
    state-lock-table = {{q .State.LockTable}}
{{- end}}{{if .State.KMSKey}}
    state-kms-key = {{q .State.KMSKey}}
{{- end}}{{end}}
  EOT
}
{{if .Subject}}
output "plan_role_arn" {
  description = "The plan-role input of the GitHub Action."
  value       = aws_iam_role.plan.arn
}
{{end}}
{{- define "state"}}  statement {
    actions   = ["s3:ListBucket"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::{{.Bucket}}"]
  }
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::{{.Bucket}}/{{.Key}}"]
  }
{{template "lock" .}}{{end}}
{{- define "planstate"}}  statement {
    actions   = ["s3:ListBucket"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::{{.Bucket}}"]
  }
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::{{.Bucket}}/{{.Key}}"]
  }
{{template "lock" .}}{{end}}
{{- define "lock"}}  statement {
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::{{.Bucket}}/{{.Key}}.tflock"]
  }
{{if .LockTable}}  statement {
    actions   = ["dynamodb:DescribeTable", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
    resources = ["arn:${data.aws_partition.current.partition}:dynamodb:{{.Region}}:${data.aws_caller_identity.current.account_id}:table/{{.LockTable}}"]
  }
{{end}}{{if .KMSKey}}  statement {
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [{{q .KMSKey}}]
  }
{{end}}{{end}}`))

// hclString quotes a value that has been checked: no quotes, backslashes,
// newlines or template markers.
func hclString(s string) (string, error) {
	if strings.ContainsAny(s, "\"\\\n\r") || strings.Contains(s, "${") || strings.Contains(s, "%{") {
		return "", fmt.Errorf("%q can't be used here", s)
	}
	return `"` + s + `"`, nil
}
