# MasterKey Browser Autofill (experimental)

Chrome Manifest V3 extension using Native Messaging. It requests activeTab only and injects the form helper after an explicit login selection.

## Setup on Windows

Build the native host from the repository root with:
cargo build --release --manifest-path src-tauri/Cargo.toml --bin masterkey-native-host

The executable is src-tauri/target/release/masterkey-native-host.exe.

1. Open chrome://extensions and enable Developer mode.
2. Select Load unpacked and choose this browser-extension directory.
3. Copy the extension ID displayed by Chrome.
4. Run PowerShell from the repository root:
   .\browser-extension\install-host.ps1 -ExtensionId YOUR_32_CHARACTER_EXTENSION_ID -HostExe .\src-tauri\target\release\masterkey-native-host.exe
5. Reload the extension and open an HTTP or HTTPS site whose exact origin is saved in a MasterKey Login item.

## Security and limitations

- Only the active tab is available; no broad website permission is requested.
- The native host reads the local vault database and keeps the derived key in process memory. Closing the popup disconnects the host and drops the key.
- Only Login items with exact scheme, host and port matches are offered. Sibling subdomains and lookalike domains do not match.
- Password values are returned only after selecting a login. Autofill never submits forms.
- Iframes, passkeys, and save/update prompts are not implemented.
- Host registration is documented for Chrome on Windows. Linux registration and Edge testing remain outstanding.
- This is experimental, untested, and unaudited. Use sample credentials only until independent security review.
