class Oignon < Formula
  desc "Use Tor like a VPN with a country of your choice as the exit"
  homepage "https://github.com/abosnjakovic/oignon"
  version "0.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.1/oignon-0.1.1-aarch64-apple-darwin.tar.gz"
      sha256 "567ff416389a99f0a4ecf377a4d2d06f45dc7b52a5df4ae5a95266f64a5c724a"
    else
      url "https://github.com/abosnjakovic/oignon/releases/download/v0.1.1/oignon-0.1.1-x86_64-apple-darwin.tar.gz"
      sha256 "ba112874950757dcf7e1990a432ba133fb233cefebeb4c24f7bf073da1aa0d3e"
    end
  end

  def install
    bin.install "oi"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oi --version")
  end
end
