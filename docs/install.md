# Install

=== "Homebrew"

    ```bash
    brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
    brew trust --formula geek0ps/asplanned/asplanned
    brew install asplanned
    ```

    Homebrew 7 asks you to trust third-party formulas, which is what the second line does.

=== "Go"

    ```bash
    go install github.com/geek0ps/asplanned/cmd/asplanned@latest
    ```

=== "GitHub Actions"

    ```yaml
    - uses: geek0ps/asplanned@v0.1.0-alpha.10
    ```

    The action downloads the release for the runner and checks its signature and checksum. See [GitHub Actions](github-actions.md).

=== "Binary"

    Download the archive for your system from [Releases](https://github.com/geek0ps/asplanned/releases), [verify it](#verify-a-download), and put `asplanned` on your `PATH`. There are builds for macOS and Linux (amd64 and arm64) and Windows (amd64).

Check it works:

```bash
asplanned version
```

You also need Terraform or OpenTofu.

## Verify a download

Every release from v0.1.0-alpha.3 has GitHub build provenance for each archive:

```bash
gh attestation verify asplanned_*_linux_amd64.tar.gz --repo geek0ps/asplanned
```

Each release also has a `SHA256SUMS` file signed with the maintainer's SSH key. The key is on [GitHub](https://api.github.com/users/geek0ps/ssh_signing_keys) and in [`scripts/install.sh`](https://github.com/geek0ps/asplanned/blob/main/scripts/install.sh):

```bash
echo 'geek0ps namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGePVZdKLlgd5j9uCw6uK10t1mHYy8L9OHzvNjKpeD/T' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I geek0ps -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 --check --ignore-missing SHA256SUMS
```
