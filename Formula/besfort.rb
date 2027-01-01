class Besfort < Formula
  desc "Relay between AI assistants and your firewalls, network, users and backups"
  homepage "https://github.com/besfort-ai/besfort"
  url "https://github.com/besfort-ai/besfort.git",
      tag:      "v0.12.0",
      revision: "be3a4456e52db0e055182ab0f6cc2286cf6e6397"
  license all_of: ["MIT", "Apache-2.0"]

  depends_on "go" => :build

  def install
    # As in the files of a release: without cgo, and with the number of the release.
    ENV["CGO_ENABLED"] = "0"
    system "go", "build", *std_go_args(ldflags: "-X main.number=v#{version}"), "./cmd/besfort"
  end

  test do
    assert_match "besfort v#{version} (", shell_output("#{bin}/besfort --version")
  end
end
