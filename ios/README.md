# NebulaAuth Device for iOS

Native SwiftUI project for iOS 17+, packaged with xtool on Linux. See `../DEVICE-EDITION-RU.md` for feature scope, security design, build instructions and validation limits.

```bash
./build-ios.sh --sdk /path/to/Xcode_27.1.xip
# After configuring signing with xtool setup:
./build-ios.sh --sign
```

Core code is covered by Swift tests. The unsigned IPA is built by the GitHub Actions workflow below; local Linux hosts without a Swift/Xcode SDK rely on that CI for the mobile build.

Upstream attribution and AGPL-3.0 license: https://github.com/achiez/NebulaAuth

## GitHub Actions without an Apple account

The root `.github/workflows/build-ios.yml` builds on GitHub's macOS runner. Xcode is already installed there: no Xcode.xip download or Apple login is needed. The workflow produces the `NebulaAuth-Device-iPhone-unsigned` artifact with `NebulaDevice.ipa` and its SHA-256 checksum. It does not use or upload signing certificates.

Sign the resulting IPA with your own existing certificate and matching provisioning profile. A public `.cer` file alone cannot sign an app; signing needs a private key, normally exported as `.p12`, plus the profile and, if set, the P12 password.

The `nebula-device://` URL scheme is registered in Info.plist. A standard iPhone Camera scan can offer to open the installed app; the incoming link is queued until the user unlocks the vault. The workflow verifies that the final app bundle retains this registration. On-device Camera behavior still needs to be tested after installation.
