class Oignon < Formula
  desc "Use Tor like a VPN with a country of your choice as the exit"
  homepage "https://github.com/abosnjakovic/oignon"
  version "0.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.1/oignon-0.1.1-aarch64-apple-darwin.tar.gz"
      sha256 "0019dfc4b32d63c1392aa264aed2253c1e0c2fb09216f8e2cc269bbfb8bb49b5"
    else
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.1/oignon-0.1.1-x86_64-apple-darwin.tar.gz"
      sha256 "0019dfc4b32d63c1392aa264aed2253c1e0c2fb09216f8e2cc269bbfb8bb49b5"
    end
  end

  def install
    bin.install "oi"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oi --version")
  end
end
