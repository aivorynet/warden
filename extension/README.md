# Save to Warden (Edge extension)

Manifest V3 extension. It saves a token from a provider page to Warden. Warden checks the token with its
provider. A token that it cannot check goes to the inbox, and you accept it in the Warden app or the CLI.

## Rules

- Capture runs only on a user action: the popup button "Scan this page" or the context menu "Save selection to Warden".
- The extension has no host permissions. It uses `activeTab` and injects a function with `chrome.scripting`.
- The origin comes from the browser tab URL. It never comes from page content.
- The popup shows the value masked (prefix and last 4 characters).
- "Enter it yourself" opens the form without a scan. "Change" replaces a value that the scan found. The form also
  opens when a scan or a selection has no token.
- The type list decides the inputs: AWS has two, a GCP key file has a text box, and Azure, GitLab and OpenAI have
  extra fields from the catalog. When a required field is empty, the token waits in the inbox with the other fields.
- The form survives a closed popup: the service worker keeps it in memory, per page origin, for 5 minutes at most.
- A Warden app older than 2026.12.1 does not read the fields. The popup then refuses to send them.
- The value never goes to `chrome.storage`. It goes only to the native host `net.aivory.warden`.

## Extension ID

The public `key` in `manifest.json` fixes the ID:

    ofafkpmfikeikdkldpkgmibfbphkmgai

The private key is in `extension/.keys/key.pem`. Git ignores it. Back it up outside the repo.
To make the Chrome Web Store or Edge Add-ons package, use this key.

## Build and test

    cd extension
    npm install
    npm run build   # tsc, then copy static files to dist/
    npm test        # build, then node:test for detectors and masking

## Manual test in Edge

1. Build the extension: `npm run build`.
2. Open `edge://extensions`. Turn on "Developer mode".
3. Click "Load unpacked". Select `extension/dist`.
4. Check that the ID is `ofafkpmfikeikdkldpkgmibfbphkmgai`.
5. Register the native host:

        awd extension install

   With `WARDEN_HOME` set, the command writes a launcher that carries `WARDEN_HOME` to the host.

   Or call `warden_native_host::register(exe_path, &["ofafkpmfikeikdkldpkgmibfbphkmgai"])` from Rust.
6. Check the registration on Windows:
   `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\net.aivory.warden` points to the manifest in
   `%LOCALAPPDATA%\Aivory\Warden\native-host\net.aivory.warden.json`.
   On macOS and Linux the manifest is in the per-user `NativeMessagingHosts` folder of Edge and Chrome.
7. Start the Warden daemon. `awd extension install` creates the pairing token (`inbox_write` + `extension_add`).
8. Open a local test page that shows a fake token, for example `glpat-` followed by 20 random characters.
9. Click the extension icon and click "Scan this page". Check that the value shows masked.
10. Check the type and the name. Click "Save to Warden". Check that the status line says "Saved to Warden as <name>".
11. Open the Warden app or run `awd list`. Check that the token is there. A token that the provider check rejects goes to the inbox.
12. Select a token on the page, right-click, and choose "Save selection to Warden". Check that the popup opens with the masked value.
13. Click "Enter it yourself". Type a value, select "Azure Entra app", and fill only the tenant ID. Click "Save to Warden".
    Check that the inbox in the Warden app shows the tenant ID.
14. Unregister: `awd extension uninstall`, or `warden_native_host::unregister()`.

## Notes

- Fonts are IBM Plex Sans and JetBrains Mono when installed. The popup loads no remote font.
- With `extension_add` the host sends `ExtensionSave` (origin, label, provider hint, end date, fields, value). Without it the
  host falls back to `InboxAdd`.
- When Warden does not run, the popup says so and disables Save.
- A token with only `inbox_write` cannot call `inbox_list`. The popup then shows a note and the inbox shows in the app.
