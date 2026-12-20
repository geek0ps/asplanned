package runner

// ShowJSON runs `<tf> show -json <planFile>` as asplanned's own user, with no
// credentials at all.
func ShowJSON(tf, planFile, region string) ([]byte, error) {
	return Sandbox{}.ShowJSON(tf, planFile, region)
}

// Run starts the command as asplanned's own user with a clean environment
// holding only creds and the extra variables.
func Run(args []string, region string, c *Creds, extra ...string) error {
	return Sandbox{}.Run(args, region, c, extra...)
}
