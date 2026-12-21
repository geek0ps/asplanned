package awsmap

import (
	"regexp"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// vendedLogServices are services whose resources can be the source of a
// CloudWatch Logs delivery (aws_cloudwatch_log_delivery_source). Creating
// one needs <service>:AllowVendedLogDeliveryForResource on that resource, a
// permission-only action that isn't in the Service Authorization data.
var vendedLogServices = map[string]bool{
	"bedrock": true, "bedrock-agentcore": true, "cognito-idp": true, "events": true,
	"ivs": true, "mediapackage": true, "mediatailor": true, "pcs": true,
	"qbusiness": true, "sagemaker": true, "ses": true, "workmail": true,
}

var vendedLogResource = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/._:-]*$`)

// vendedLogService returns the service of a delivery source's resource_arn
// when asplanned may allow vended log delivery for it: an exact ARN in the
// target partition, region and account, of a service that sends vended logs.
func vendedLogService(arn string, t Target) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return ""
	}
	partition, svc, region, account, res := parts[1], parts[2], parts[3], parts[4], parts[5]
	if partition != t.Partition || region != t.Region || account != t.Account || !vendedLogServices[svc] {
		return ""
	}
	if !vendedLogResource.MatchString(res) {
		return ""
	}
	return svc
}

// vendedLogGrant is the grant a log delivery source needs on its resource.
// ok is false, with a note, when the resource isn't known exactly.
func (c ctx) vendedLogGrant() (g Grant, note string, ok bool) {
	if c.rc.Type != "aws_cloudwatch_log_delivery_source" || (c.op != tfplan.OpCreate && c.op != tfplan.OpUpdate) {
		return Grant{}, "", false
	}
	arn, known := c.resolve("resource_arn")
	if !known {
		return Grant{}, "left out AllowVendedLogDeliveryForResource (resource_arn isn't known at plan time)", false
	}
	svc := vendedLogService(arn, c.t)
	if svc == "" {
		return Grant{}, "left out AllowVendedLogDeliveryForResource (resource_arn isn't a supported log source in this account and region)", false
	}
	return Grant{Actions: []string{svc + ":AllowVendedLogDeliveryForResource"}, Resources: []string{arn}}, "", true
}
