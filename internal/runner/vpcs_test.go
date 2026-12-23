package runner

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type fakeVPCs struct{ failPage2 bool }

func (f fakeVPCs) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	if in.NextToken == nil {
		return &ec2.DescribeVpcsOutput{Vpcs: []types.Vpc{{VpcId: aws.String("vpc-1")}}, NextToken: aws.String("2")}, nil
	}
	if f.failPage2 {
		return nil, errors.New("throttled")
	}
	return &ec2.DescribeVpcsOutput{Vpcs: []types.Vpc{{VpcId: aws.String("vpc-2")}}}, nil
}

// A missed VPC would be writable, so every page counts and any error fails.
func TestListVPCsReadsEveryPage(t *testing.T) {
	ids, err := listVPCs(context.Background(), fakeVPCs{})
	if err != nil || !slices.Equal(ids, []string{"vpc-1", "vpc-2"}) {
		t.Errorf("%v %v", ids, err)
	}
	if ids, err := listVPCs(context.Background(), fakeVPCs{failPage2: true}); err == nil {
		t.Errorf("no error, got %v", ids)
	}
}
