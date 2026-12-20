package awsmap

import (
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

func localPlan(t *testing.T, typ, key string, actions string) *tfplan.Plan {
	t.Helper()
	p, err := tfplan.Parse(strings.NewReader(`{"format_version":"1.2","resource_changes":[
	 {"address":"` + typ + `.x","mode":"managed","type":"` + typ + `","name":"x","provider_name":"registry.terraform.io/hashicorp/aws",
	  "change":{"actions":` + actions + `,"before":{"` + key + `":"old"},"after":{},"after_unknown":{"` + key + `":true}}}],
	 "configuration":{"root_module":{"resources":[{"address":"` + typ + `.x","expressions":{"` + key + `":{"references":["local.name"]}}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A value from a local can't be followed; a type that doesn't change access
// falls back to the generic mapper, with a note naming the local.
func TestUnknownFallsBackToGeneric(t *testing.T) {
	tagged := target
	tagged.Tag = Tag{"team", "a"}
	r := Map(localPlan(t, "aws_s3_bucket_versioning", "bucket", `["create"]`), tagged)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if r.Tiers["aws_s3_bucket_versioning.x"] == TierExact {
		t.Errorf("tier: %v", r.Tiers)
	}
	found := false
	for _, n := range r.Notes {
		if strings.Contains(n.Reason, "local.name") && strings.Contains(n.Reason, "not known until apply") {
			found = true
		}
	}
	if !found {
		t.Errorf("notes: %v", r.Notes)
	}
	for _, g := range r.Grants {
		for _, res := range g.Resources {
			if res == "*" {
				t.Errorf("s3 versioning should be narrowed to buckets, got %+v", g)
			}
		}
	}
}

// Without --tag, the fallback would allow any bucket, so it refuses and
// suggests --tag.
func TestUnknownWithoutTagRefuses(t *testing.T) {
	r := Map(localPlan(t, "aws_s3_bucket_versioning", "bucket", `["create"]`), target)
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "--tag") {
		t.Errorf("problems: %v", r.Problems)
	}
}

// Types that change who has access stay refused, even with --tag.
func TestUnknownStillRefusesAccessTypes(t *testing.T) {
	for _, typ := range []string{"aws_s3_bucket_policy", "aws_sqs_queue_policy"} {
		key := "bucket"
		if strings.HasPrefix(typ, "aws_sqs") {
			key = "queue_url"
		}
		tagged := target
		tagged.Tag = Tag{"team", "a"}
		r := Map(localPlan(t, typ, key, `["create"]`), tagged)
		if len(r.Problems) == 0 {
			t.Errorf("%s: want refused, got grants %v", typ, r.Grants)
		}
	}
}

// A replacement whose create falls back isn't reported as exact.
func TestReplaceTierIsTheLooser(t *testing.T) {
	tagged := target
	tagged.Tag = Tag{"team", "a"}
	r := Map(localPlan(t, "aws_s3_bucket_versioning", "bucket", `["delete","create"]`), tagged)
	if r.Tiers["aws_s3_bucket_versioning.x"] == TierExact {
		t.Errorf("tier: %v", r.Tiers)
	}
}

// Types the review found falling back through the old keyword list stay
// refused with --tag.
func TestFallbackAllowListOnly(t *testing.T) {
	tagged := target
	tagged.Tag = Tag{"team", "a"}
	for typ, key := range map[string]string{
		"aws_lambda_function_url":                            "function_name",
		"aws_sns_topic_subscription":                         "topic_arn",
		"aws_cloudwatch_log_subscription_filter":             "log_group_name",
		"aws_s3_bucket_replication_configuration":            "bucket",
		"aws_s3_bucket_notification":                         "bucket",
		"aws_s3_bucket_server_side_encryption_configuration": "bucket",
		"aws_s3_bucket_object_lock_configuration":            "bucket",
	} {
		if _, exact := mappers[typ]; !exact {
			continue
		}
		r := Map(localPlan(t, typ, key, `["create"]`), tagged)
		if len(r.Problems) == 0 {
			t.Errorf("%s fell back: %v", typ, r.Notes)
		}
	}
}
