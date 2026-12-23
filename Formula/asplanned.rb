# Homebrew formula. Install with:
#   brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
#   brew install asplanned
class Asplanned < Formula
  desc "Run terraform apply with AWS credentials limited to the reviewed plan"
  homepage "https://github.com/geek0ps/asplanned"
  url "https://github.com/geek0ps/asplanned/archive/refs/tags/v0.1.0-alpha.8.tar.gz"
  sha256 "a8a6163e2f4e9f524d4000ddf5688f84bedea771a784aaed7a3175949f7fe911"
  license "Apache-2.0"
  head "https://github.com/geek0ps/asplanned.git", branch: "main"

  depends_on "go" => :build

  def install
    system "go", "build", *std_go_args(ldflags: "-X main.version=v#{version}"), "./cmd/asplanned"
  end

  test do
    assert_match "v#{version}", shell_output("#{bin}/asplanned version")
  end
end
