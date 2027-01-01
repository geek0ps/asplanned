package main

import (
	"errors"
	"flag"
	"fmt"
	"os/exec"
)

// cmdApply is exec for the usual case: apply a saved plan with Terraform or
// OpenTofu.
func cmdApply(args []string) error {
	if planIsAzure(args) {
		return errors.New("apply is for AWS; on Azure use: asplanned exec --azure-client-id ... -- terraform apply plan.tfplan")
	}
	o, pos, err := parseApplyFlags(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("apply needs one saved plan, for example: asplanned apply plan.tfplan")
	}
	o.planFile = pos[0]
	bin, err := toolBinary(o.tool)
	if err != nil {
		return err
	}
	o.cmdArgs = []string{bin, "apply", "-input=false", o.planFile}
	return runExec(o)
}

func parseApplyFlags(args []string) (execOpts, []string, error) {
	var o execOpts
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	addExecFlags(fs, &o)
	pos, err := parseAnywhere(fs, args)
	if err != nil {
		return o, nil, err
	}
	return o, pos, applyConfig(fs, o.config, o.runAs.user)
}

// toolBinary is terraform or tofu: the one asked for, else the one that is
// installed. With both installed it asks, because a plan can only be applied
// by the tool that made it.
func toolBinary(tool string) (string, error) {
	switch tool {
	case "terraform", "tofu":
		if _, err := exec.LookPath(tool); err != nil {
			return "", err
		}
		return tool, nil
	case "":
	default:
		return "", fmt.Errorf("--tool is terraform or tofu, not %q", tool)
	}
	_, errTF := exec.LookPath("terraform")
	_, errTofu := exec.LookPath("tofu")
	switch {
	case errTF == nil && errTofu == nil:
		return "", fmt.Errorf("both terraform and tofu are installed; say which one made the plan with --tool terraform or --tool tofu, or tool = \"tofu\" in %s", configName)
	case errTF == nil:
		return "terraform", nil
	case errTofu == nil:
		return "tofu", nil
	}
	return "", errors.New("neither terraform nor tofu is on PATH")
}
