# Release template for chrisblaschke/homebrew-tap (Formula/wirecall.rb).
# Generate a release-ready formula from dist/checksums.txt via:
#   scripts/render-homebrew-formula.sh <version> dist/checksums.txt Formula/wirecall.rb
# Install once published to chrisblaschke/homebrew-tap:
#   brew install chrisblaschke/tap/wirecall
class Wirecall < Formula
  desc "Research people, companies and the web from the terminal"
  homepage "https://github.com/chrisblaschke/wirecall"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "wirecall"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wirecall version")
    system bin/"wirecall", "verify", "--origins"
  end
end
