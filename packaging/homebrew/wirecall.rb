# Release template only. Wirecall has no published Homebrew tap yet.
# Publish only after the v0.2.0 release assets are live and the hashes below are set.
class Wirecall < Formula
  desc "Research people, companies and the web from the terminal"
  homepage "https://github.com/chrisblaschke/wirecall"
  version "0.2.0"
  license "MIT"

  # Replace each placeholder SHA-256 with its entry in checksums.txt before publishing.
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
