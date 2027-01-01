package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/geek0ps/asplanned/internal/policy"
)

// stateFlags say where Terraform keeps its state, when that is an S3 bucket
// reached with the same credentials as the apply. The user names it:
// asplanned doesn't take it from .terraform or the plan file, which a
// provider could have changed during `terraform plan` to get write access to
// another stack's state.
type stateFlags struct {
	url, region, lockTable, kmsKey string
}

// stateLoc is a checked state location.
type stateLoc struct {
	bucket, key, region, lockTable, kmsKey string
}

// stateSid starts the Sid of every state statement.
const stateSid = "State"

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	// No *, ? or $: they are wildcards and variables in a policy resource.
	stateKey   = regexp.MustCompile(`^[A-Za-z0-9!_.'()/:=@+, -]{1,1000}$`)
	regionName = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]+$`)
	tableName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,255}$`)
	kmsKeyARN  = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$`)
)

// parseState checks the flags. It returns nil if no state is set. region is
// the plan's region, the default for the state's.
func parseState(f stateFlags, region string) (*stateLoc, error) {
	if f.url == "" || f.url == "none" {
		if f.region != "" || f.lockTable != "" || f.kmsKey != "" {
			return nil, errors.New("--state-region, --state-lock-table and --state-kms-key need --state s3://BUCKET/KEY")
		}
		return nil, nil
	}
	rest, ok := strings.CutPrefix(f.url, "s3://")
	bucket, key, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || !bucketName.MatchString(bucket) || !stateKey.MatchString(key) || strings.HasPrefix(key, "/") {
		return nil, fmt.Errorf("--state must be s3://BUCKET/KEY with the full key of the state object and no wildcards, or none; got %q", f.url)
	}
	s := &stateLoc{bucket: bucket, key: key, region: f.region, lockTable: f.lockTable, kmsKey: f.kmsKey}
	if s.region == "" {
		s.region = region
	}
	if s.region != "" && !regionName.MatchString(s.region) {
		return nil, fmt.Errorf("--state-region %q is not an AWS region", s.region)
	}
	if s.lockTable != "" && !tableName.MatchString(s.lockTable) {
		return nil, fmt.Errorf("--state-lock-table must be a DynamoDB table name, got %q", s.lockTable)
	}
	if s.kmsKey != "" && !kmsKeyARN.MatchString(s.kmsKey) {
		return nil, fmt.Errorf("--state-kms-key must be a KMS key ARN (arn:aws:kms:REGION:ACCOUNT:key/ID), got %q", s.kmsKey)
	}
	return s, nil
}

// statements allow Terraform to read and write this one state object and its
// lock, and nothing else in the bucket or table.
func (s *stateLoc) statements(partition, account string) []policy.Statement {
	if s == nil {
		return nil
	}
	b := "arn:" + partition + ":s3:::" + s.bucket
	cond := func(kv ...any) map[string]map[string][]string {
		c := map[string]map[string][]string{"StringEquals": {"aws:RequestedRegion": {s.region}}}
		for i := 0; i+2 < len(kv); i += 3 {
			op, k, v := kv[i].(string), kv[i+1].(string), kv[i+2].([]string)
			if c[op] == nil {
				c[op] = map[string][]string{}
			}
			c[op][k] = v
		}
		return c
	}
	out := []policy.Statement{
		{Sid: stateSid + "List", Effect: "Allow", Action: "s3:ListBucket", Resource: b, Condition: cond()},
		{Sid: stateSid + "Object", Effect: "Allow", Action: []string{"s3:GetObject", "s3:PutObject"}, Resource: b + "/" + s.key, Condition: cond()},
		{Sid: stateSid + "Lock", Effect: "Allow", Action: []string{"s3:DeleteObject", "s3:GetObject", "s3:PutObject"}, Resource: b + "/" + s.key + ".tflock", Condition: cond()},
	}
	if s.lockTable != "" {
		// The table is shared by every stack: only this state's two items.
		id := s.bucket + "/" + s.key
		out = append(out, policy.Statement{Sid: stateSid + "LockTable", Effect: "Allow",
			Action:    []string{"dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem"},
			Resource:  "arn:" + partition + ":dynamodb:" + s.region + ":" + account + ":table/" + s.lockTable,
			Condition: cond("ForAllValues:StringEquals", "dynamodb:LeadingKeys", []string{id, id + "-md5"}, "Null", "dynamodb:LeadingKeys", []string{"false"})},
			policy.Statement{Sid: stateSid + "LockTableInfo", Effect: "Allow", Action: "dynamodb:DescribeTable",
				Resource: "arn:" + partition + ":dynamodb:" + s.region + ":" + account + ":table/" + s.lockTable, Condition: cond()})
	}
	if s.kmsKey != "" {
		suffix := "amazonaws.com"
		if partition == "aws-cn" {
			suffix = "amazonaws.com.cn"
		}
		out = append(out, policy.Statement{Sid: stateSid + "Key", Effect: "Allow",
			Action: []string{"kms:Decrypt", "kms:GenerateDataKey"}, Resource: s.kmsKey,
			Condition: cond("StringEquals", "kms:ViaService", []string{"s3." + s.region + "." + suffix},
				// S3 names the object it encrypts, or the bucket when the
				// bucket has an S3 Bucket Key. Without this, the key would
				// also open other buckets' objects.
				"StringEquals", "kms:EncryptionContext:aws:s3:arn", []string{b, b + "/" + s.key, b + "/" + s.key + ".tflock"})})
	}
	return out
}

// backendS3 is the S3 backend `terraform init` set up.
type backendS3 struct {
	Bucket        string `json:"bucket"`
	Key           string `json:"key"`
	Region        string `json:"region"`
	Prefix        string `json:"workspace_key_prefix"`
	DynamoDBTable string `json:"dynamodb_table"`
	KMSKeyID      string `json:"kms_key_id"`
	AccessKey     string `json:"access_key"`
	RoleARN       string `json:"role_arn"`
	AssumeRole    any    `json:"assume_role"`
}

// readBackend reads the S3 backend from the data directory in dir. It
// returns nil if there is none. The files may have been written by the
// run-as user, so this is used only to tell the user what is wrong, never to
// decide what to allow.
func readBackend(dir string) (*backendS3, error) {
	data := os.Getenv("TF_DATA_DIR")
	if data == "" {
		data = ".terraform"
	}
	if !filepath.IsAbs(data) {
		data = filepath.Join(dir, data)
	}
	b, err := readSmall(filepath.Join(data, "terraform.tfstate"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Backend *struct {
			Type   string          `json:"type"`
			Config json.RawMessage `json:"config"`
		} `json:"backend"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("reading the backend from %s: %w", data, err)
	}
	if f.Backend == nil || f.Backend.Type != "s3" {
		return nil, nil
	}
	var c backendS3
	if err := json.Unmarshal(f.Backend.Config, &c); err != nil {
		return nil, fmt.Errorf("reading the S3 backend from %s: %w", data, err)
	}
	ws := os.Getenv("TF_WORKSPACE")
	if ws == "" {
		if b, err := readSmall(filepath.Join(data, "environment")); err == nil {
			ws = strings.TrimSpace(string(b))
		}
	}
	if ws != "" && ws != "default" {
		if c.Prefix == "" {
			c.Prefix = "env:"
		}
		c.Key = c.Prefix + "/" + ws + "/" + c.Key
	}
	return &c, nil
}

// readSmall reads a regular file of up to 1 MiB.
func readSmall(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, fmt.Errorf("%s is not a small regular file", path)
	}
	return os.ReadFile(path)
}

// checkBackend stops a run that would fail when Terraform reads or saves its
// state: an S3 backend that --state doesn't name, or names differently.
func checkBackend(b *backendS3, f stateFlags, s *stateLoc, region string) error {
	if b == nil || f.url == "none" {
		return nil
	}
	if b.AccessKey != "" {
		return nil // the backend has credentials of its own
	}
	if b.RoleARN != "" || b.AssumeRole != nil {
		return errors.New("the S3 backend assumes a role of its own, which the limited credentials can't do. Remove assume_role from the backend and let the apply role reach the state bucket, or pass --state none if the backend gets credentials another way")
	}
	want := []string{fmt.Sprintf("state = %q", "s3://"+b.Bucket+"/"+b.Key)}
	ok := s != nil && s.bucket == b.Bucket && s.key == b.Key
	if b.Region != "" && b.Region != region {
		want = append(want, fmt.Sprintf("state-region = %q", b.Region))
		ok = ok && s.region == b.Region
	} else if s != nil && b.Region != "" {
		ok = ok && s.region == b.Region
	}
	if b.DynamoDBTable != "" {
		want = append(want, fmt.Sprintf("state-lock-table = %q", b.DynamoDBTable))
		ok = ok && s.lockTable == b.DynamoDBTable
	}
	if b.KMSKeyID != "" {
		if kmsKeyARN.MatchString(b.KMSKeyID) {
			want = append(want, fmt.Sprintf("state-kms-key = %q", b.KMSKeyID))
			ok = ok && s.kmsKey == b.KMSKeyID
		} else { // an ID or alias: it can't be compared with an ARN
			want = append(want, fmt.Sprintf("state-kms-key = \"arn:aws:kms:...\" (the full key ARN of %q)", b.KMSKeyID))
			ok = ok && s.kmsKey != ""
		}
	}
	if ok {
		return nil
	}
	what := "asplanned needs to know about it, because the limited credentials can only reach the state you name"
	if s != nil {
		what = "that isn't what --state and its options say"
	}
	return fmt.Errorf("Terraform keeps its state in S3, and %s. If this is the right state, put this in %s (or pass the same names as flags):\n\n  %s\n", what, configName, strings.Join(want, "\n  "))
}
