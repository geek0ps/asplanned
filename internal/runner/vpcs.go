package runner

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// VPCs lists the IDs of every VPC in the region, including shared ones.
func VPCs(ctx context.Context, region string, c *Creds) ([]string, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return nil, err
	}
	return listVPCs(ctx, ec2.NewFromConfig(cfg))
}

func listVPCs(ctx context.Context, api ec2.DescribeVpcsAPIClient) ([]string, error) {
	var ids []string
	pages := ec2.NewDescribeVpcsPaginator(api, &ec2.DescribeVpcsInput{})
	for pages.HasMorePages() {
		out, err := pages.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing the VPCs that already exist: %w", err)
		}
		for _, v := range out.Vpcs {
			if id := aws.ToString(v.VpcId); id != "" {
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}
