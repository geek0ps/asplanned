package awsmap

import (
	"os"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// A log delivery source needs <service>:AllowVendedLogDeliveryForResource
// on the resource it reads logs from, and only on that resource. The action
// is permission-only, so it isn't in the Service Authorization data.
func TestDeliverySourceAllowsVendedLogsOnItsResource(t *testing.T) {
	raw, err := os.ReadFile("testdata/modules/eventbridge.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := tfplan.Parse(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	const bus = "arn:aws:events:eu-west-1:111122223333:event-bus/asplanned-coverage-ci-fixt00-eventbridge-bus"
	for _, tag := range []Tag{{}, {"asplanned-coverage-run", "fixt00"}} {
		res := Map(p, Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: tag})
		found := false
		for _, g := range res.Grants {
			for _, a := range g.Actions {
				if !strings.HasSuffix(a, ":AllowVendedLogDeliveryForResource") {
					continue
				}
				if a != "events:AllowVendedLogDeliveryForResource" || len(g.Resources) != 1 || g.Resources[0] != bus {
					t.Errorf("tag %v: got %s on %v, want events:AllowVendedLogDeliveryForResource on %s", tag, a, g.Resources, bus)
				}
				found = true
			}
		}
		if !found {
			t.Errorf("tag %v: no AllowVendedLogDeliveryForResource grant", tag)
		}
	}
}

func TestVendedLogsResourceChecks(t *testing.T) {
	tg := Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333"}
	for arn, want := range map[string]string{
		"arn:aws:events:eu-west-1:111122223333:event-bus/b":    "events",
		"arn:aws:events:eu-west-1:444455556666:event-bus/b":    "", // another account
		"arn:aws:events:us-east-1:111122223333:event-bus/b":    "", // another region
		"arn:aws:events:eu-west-1:111122223333:event-bus/*":    "", // a pattern
		"arn:aws:iam::111122223333:role/r":                     "", // not a log source
		"arn:aws-cn:events:eu-west-1:111122223333:event-bus/b": "", // another partition
		"not an arn": "",
	} {
		if got := vendedLogService(arn, tg); got != want {
			t.Errorf("vendedLogService(%q) = %q, want %q", arn, got, want)
		}
	}
}

// The reference lists logs:DeleteDeliverySource on delivery-destination only,
// though AWS checks it on the delivery source. A destroy, where no other
// action names delivery-source, must still get the source's exact ARN.
func TestDeleteDeliverySourceOnItsOwnARN(t *testing.T) {
	const src = "arn:aws:logs:eu-west-1:111122223333:delivery-source:bus-logs"
	plan := `{"format_version":"1.2","resource_changes":[{"address":"aws_cloudwatch_log_delivery_source.s","mode":"managed","type":"aws_cloudwatch_log_delivery_source","name":"s","provider_name":"registry.terraform.io/hashicorp/aws",
	 "change":{"actions":["delete"],"before":{"arn":"` + src + `","name":"bus-logs","log_type":"ERROR_LOGS","resource_arn":"arn:aws:events:eu-west-1:111122223333:event-bus/b","tags_all":{"asplanned-coverage-run":"fixt00"}},"after":null,"after_unknown":{}}}]}`
	p, err := tfplan.Parse(strings.NewReader(plan))
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []Tag{{}, {"asplanned-coverage-run", "fixt00"}} {
		res := Map(p, Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: tag})
		ok := false
		for _, g := range res.Grants {
			for _, a := range g.Actions {
				if a == "logs:DeleteDeliverySource" {
					for _, r := range g.Resources {
						if r == src {
							ok = true
						}
					}
				}
			}
		}
		if !ok {
			t.Errorf("tag %v: logs:DeleteDeliverySource not granted on %s: %+v", tag, src, res.Grants)
		}
	}
}
