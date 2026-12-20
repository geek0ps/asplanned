package awsmap

import (
	"strings"
	"testing"
)

func ebsPlan(key string) string {
	after := `"availability_zone":"eu-west-1a","size":8`
	unknown := `"id":true,"arn":true`
	if key == "unknown" {
		unknown += `,"kms_key_id":true`
	} else {
		after += `,"kms_key_id":"` + key + `","encrypted":true`
	}
	return `{"format_version":"1.2","resource_changes":[{"address":"aws_ebs_volume.v","mode":"managed","type":"aws_ebs_volume","name":"v",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{` + after + `},"after_unknown":{` + unknown + `}}}]}`
}

// A resource using an existing customer key gets KMS actions on that key
// only, through its service (#13).
func TestCustomerKeyGrant(t *testing.T) {
	const key = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	for _, k := range []string{key, "1234abcd-12ab-34cd-56ef-1234567890ab"} {
		r := Map(parse(t, ebsPlan(k)), target)
		if len(r.Problems) != 0 {
			t.Fatalf("%s: %v", k, r.Problems)
		}
		kms := 0
		for _, g := range r.Grants {
			for _, a := range g.Actions {
				if !strings.HasPrefix(a, "kms:") {
					continue
				}
				kms++
				if len(g.Resources) != 1 || g.Resources[0] != key {
					t.Errorf("%s on %v", a, g.Resources)
				}
				if g.Condition["StringEquals"]["kms:ViaService"][0] != "ec2.eu-west-1.amazonaws.com" {
					t.Errorf("%s condition %v", a, g.Condition)
				}
				if strings.EqualFold(a, "kms:CreateGrant") && g.Condition["Bool"]["kms:GrantIsForAWSResource"][0] != "true" {
					t.Errorf("CreateGrant condition %v", g.Condition)
				}
			}
		}
		if kms == 0 {
			t.Errorf("%s: no KMS grants in %+v", k, r.Grants)
		}
	}
}

func TestCustomerKeyRefused(t *testing.T) {
	for k, want := range map[string]string{"unknown": "isn't known until apply", "alias/app": "alias",
		"arn:aws:kms:eu-west-1:999988887777:key/1234abcd-12ab-34cd-56ef-1234567890ab": "another account",
		"arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab": "another account or region"} {
		r := Map(parse(t, ebsPlan(k)), target)
		if len(r.Problems) == 0 || !strings.Contains(r.Problems[0].Reason, want) {
			t.Errorf("%s: %v", k, r.Problems)
		}
	}
}

// Decrypting through a service whose reads return decrypted data is refused.
func TestCustomerKeyNoDecryptViaLambda(t *testing.T) {
	r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_lambda_event_source_mapping.m","mode":"managed","type":"aws_lambda_event_source_mapping","name":"m",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"function_name":"f","event_source_arn":"arn:aws:sqs:eu-west-1:111122223333:q","kms_key_arn":"arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"},"after_unknown":{"uuid":true}}}]}`), target)
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if strings.EqualFold(a, "kms:Decrypt") {
				t.Errorf("granted %s: %+v", a, g)
			}
		}
	}
}
