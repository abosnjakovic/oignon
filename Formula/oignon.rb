class Oignon < Formula
  desc "Use Tor like a VPN with a country of your choice as the exit"
  homepage "https://github.com/abosnjakovic/oignon"
  version "0.1.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.2/oignon-0.1.2-aarch64-apple-darwin.tar.gz"
      sha256 "d5134309c0740ab3e1b3532aac3c317697c411d0715d70a4223c2073e82ad58c"
    else
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.2/oignon-0.1.2-x86_64-apple-darwin.tar.gz"
      sha256 "31ce42b65e5c75d47f0590a9fc8ac8ba8195d8c0d2f1cdf57ae65a89ab31aa8f"
    end
  end

  def install
    bin.install "oi"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oi --version")
  end
end
