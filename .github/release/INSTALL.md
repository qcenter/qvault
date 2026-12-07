# Install the QVault desktop beta

Download the ZIP for your browser from this release and extract it to a permanent folder. Each ZIP contains a manifest.json at its root.

- **Chromium (including Chrome and Dia)** — Open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select the extracted folder.
- **Firefox desktop (153 or later)** — Open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**, and select the extracted `manifest.json`. Load it again after restarting Firefox.
- **Safari on macOS** — In Safari Settings → Advanced enable developer features. Under Developer choose **Add Temporary Extension**, select the extracted folder, and enable QVault in Extensions. Safari removes temporary extensions on quit or after 24 hours.

Open the QVault toolbar icon and choose **Set up QVault** or **Restore an existing vault**. Use fictional entries for beta testing. Before updating an existing installation, download an encrypted backup and keep your recovery key. For unpacked Chromium updates, replace the files in the original installation folder and click **Reload**.

To verify a download on macOS, run `shasum -a 256 <downloaded-zip>` and compare the result with its entry in SHA256SUMS.
