# Homebrew formula. Install with:
#   brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
#   brew install asplanned
class Asplanned < Formula
  desc "Run terraform apply with AWS credentials limited to the reviewed plan"
  homepage "https://github.com/geek0ps/asplanned"
  url "https://github.com/geek0ps/asplanned/archive/refs/tags/v0.1.0-alpha.7.tar.gz"
  sha256 "39f37c7114703b378c15954cdef89c60bc90b076c985126c4ba0fbc263fd42f2"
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
