<img src="assets/icons/icon-128.png" width="72" height="72" alt="QVault icon">

# QVault 0.66.0

> **Experimental.** QVault is an unaudited preview. It has had no independent security review, and parts of it have only been tested with simulated services. Try it with test data. If you use it for real passwords, keep another copy of them somewhere else.

QVault is a password manager for Chromium browsers, with an experimental Firefox desktop build, built on [Quilibrium](https://quilibrium.com): your encrypted vault is stored in QStorage and can be protected by a second lock in QKMS. It is an independent project and not an official Quilibrium product.

## How it works

- **You unlock with a passkey**, for example Touch ID. There is no master password to type or to guess.
- **Your passwords are encrypted on your computer** with a random key that never leaves it unencrypted. Only encrypted data is uploaded.
- **The encrypted vault is kept in your own QStorage bucket.** Every save uploads a new encrypted copy, and every unlock loads the newest one.
- **Second lock (optional, recommended).** A QKMS key is split in two. One half stays with the QKMS service, the other in your encrypted profile on your computer. Opening the vault needs both, so a copy of your files alone is not enough, and the service alone cannot read anything either: it only ever handles data that is already locked with your own key.
- **Recovery key.** Shown once at the end of setup. It is the only way in if the passkey is lost. If you lose both, nobody can recover the vault.
- **Filling is your choice.** QVault fills a login only when you pick an entry, only on the exact website it was saved for, and never submits the form.
- **It locks itself** after five minutes without use (1, 5, 15 or 30, your choice), when the browser closes, and as soon as the computer locks or goes to sleep with a lock screen.

What is stored where:

| Where | What |
| --- | --- |
| This browser | Your encrypted profile: storage access details, the vault key and, with the second lock, your half of the QKMS key. It opens only with your passkey or recovery key. |
| Your QStorage bucket | Encrypted copies of the vault under `qvault/<profile id>/`. |
| QKMS (second lock only) | The service's half of the key. |
| Your passkey provider | The passkey, for example in iCloud Keychain or Google Password Manager. |

## What you need

- A Chromium browser that supports passkeys with the PRF extension. Chrome on macOS with Touch ID is the tested combination. The **Diagnostics** page has a passkey check that tells you whether yours works.
- A Quilibrium account with an access key from QConsole that may use QStorage and, for the second lock, QKMS.

## Desktop beta downloads

[GitHub Releases](https://github.com/qcenter/qvault/releases) lists published betas. Each desktop beta includes a ZIP for Chromium, Firefox and Safari, an installation guide and SHA256 checksums. Download the ZIP named for your browser and follow the guide on the release page.

Maintainers can publish a prerelease by pushing a tag matching the manifest and package version, such as `v0.66.0-beta.1` or `v0.66.0`. The desktop release workflow verifies the committed files, packages each browser, uploads the assets to a draft and publishes the completed prerelease.

## Install from the repository in developer mode

### Chromium

From a fresh checkout with Node.js 24 and npm installed:

```sh
git clone https://github.com/qcenter/qvault.git
cd qvault
npm run build:chromium
```

Open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked**, and select `artifacts/chromium`. Keep that folder in place. After updating the checkout, run `npm run build:chromium` again and click **Reload** on the QVault card. The packaging command uses the committed bundles and needs no dependency installation.

If QVault is already loaded from the repository root, keep updating and reloading that installation in place. Removing the extension deletes its local profile.

The browser may show a warning about developer-mode extensions at startup. That is expected for anything loaded this way.

### Firefox desktop (experimental)

With Firefox 153 or newer and Node.js 24 installed, package the extension from a fresh checkout.

```sh
git clone https://github.com/qcenter/qvault.git
cd qvault
npm ci
npm run build:firefox
```

Open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**, and select `artifacts/firefox/manifest.json`. The generated folder contains the shared UI and cryptography with a separate Firefox manifest and background page. The Chromium manifest in the repository root stays unchanged.

After editing bundled source files, run `npm run build` and `npm run build:firefox`, then click **Reload** on the QVault card in `about:debugging`.

This is an unsigned development build: Firefox removes the temporary add-on when it exits. Use fictional test entries and keep an encrypted backup; normal installation and updates need a Mozilla-signed release. Before creating a vault, run **Diagnostics → Passkey check** with your actual provider. Automated Firefox tests simulate the authenticator and do not establish that physical Touch ID/PRF works.

The Firefox background page is persistent (Manifest V2), so closing the popup does not discard the open vault or its QKMS worker. The existing idle lock still applies. Firefox uses the reserved RP ID `qvault.invalid` for passkeys: its extra host permission enables local WebAuthn, and QVault makes no network requests to that address. Chromium passkeys retain their existing RP. To move a Chromium vault to Firefox, restore its encrypted backup and use the recovery key to add a Firefox passkey, as on a new computer.

### Safari desktop (experimental)

Run `npm ci` and `npm run build:safari` in the checkout. In Safari Settings → Advanced enable developer features, then choose Developer → Add Temporary Extension and select the generated `artifacts/safari` folder. Enable QVault in Extensions. After rebuilding, use Reload for the temporary extension. Safari removes temporary extensions on quit or after 24 hours. [Apple development installation instructions](https://developer.apple.com/documentation/safariservices/running-your-safari-web-extension)

The standalone passkey check passed on macOS Safari 26.6.2. Test setup, unlock and filling with a fictional login before using this experimental desktop package.

## First setup

1. Click the QVault icon and choose **Set up QVault**.
2. Enter a bucket name, the region, and your access key ID and secret. If the bucket does not exist, QVault creates it as private. The Storage help link on the Setup page explains the permissions.
3. Leave **Add a second lock with QKMS** on unless you only want to try things quickly. Below it you choose the key: **BLS12-381** (new) is created by your browser and the service together, so neither holds all of it, and takes seconds; **RSA-2048** is created by the service and then split, and adds one to two minutes. Under **Use a separate access key for QKMS** you can give QKMS its own access key, so the first one only needs to reach storage.
4. Choose **Set up vault with passkey** and confirm with Touch ID or your device's prompt. The four steps at the top show progress.
5. Save the recovery key when it is shown. It cannot be shown again.
6. Close the tab, click the QVault icon and choose **Unlock with passkey**.

If setup fails, nothing is saved and you can start again. An unused QKMS key and passkey may be left behind.

## Everyday use

- **Signing up somewhere.** With the Q button on the page, click it in the password field and choose **Generate a password**: it is filled into the form and saved at once. **Save this login** stores what you typed into a login or sign-up form. Both happen only when you click them, and only for the website you are on. After you send a login or sign-up form, QVault asks on the page whether to save or update what you typed (on a login split over two pages it joins the name from the first page to the password from the second); it is saved only if you choose Save, the question is not shown for a login that is already saved, and nothing is kept while the vault is locked. This works on pages where the Q button is present. When you open the Q panel on a filled-in form, QVault likewise compares what is typed with what is saved, so a login that is already saved is not offered again and a changed password is offered as an update.
- **Changing a password on a website.** On the change-password form click the Q button in the current-password field and pick the entry: only that field is filled. Then click the Q in the new-password field and choose **Generate a password**; the repeat field is filled too and the saved login is updated. The password that was replaced is kept with the entry and shown under **Show**, in case the website refused the new one.
- **Add:** the **+** button. **Fill:** open QVault on the login page and click the suggested entry. **Edit or delete:** the **⋯** menu on a row.
- **Q button on websites.** By default QVault can touch a page only after you open it there. To get a Q button beside login fields on every HTTPS site, turn on **Q button on all websites** under Settings in the popup; the browser asks for permission, and you can turn it off again in the same place.
- **Seeing a saved password.** The editor does not load the saved password. **Show** opens a small window that asks for your passkey again (the recovery key is offered only if the passkey cannot be used on that computer) and shows the password for 30 seconds with a countdown; leaving the field empty keeps the saved one. You can turn this check off under Settings; doing so locks the vault once. Filling a login on a website does not ask again.
- **Lock** with the padlock button. Unlocking again asks for the passkey. Under Settings in the popup you choose after how many unused minutes it locks by itself.
- **Toolbar icon.** The QVault icon is green only while the vault is unlocked. Locked, or before a vault is set up, it is grey. Hovering over it says the same in words.

## Using it on another computer

1. On the first computer open **Backup & restore** and choose **Download encrypted backup**.
2. Install QVault on the other computer, open **Backup & restore** there and restore that file.
3. Unlock with your passkey if it is synced to that computer. Otherwise use the recovery key; you can create a passkey for that computer in the same step.

While the vault is unlocked, each browser listens on its own QQ queue. The first unlock sets up a subscription. Later unlocks reuse its locally saved topic, queue and subscription identifiers. QVault checks the subscription and restores missing resources. After a successful save, QVault publishes a generic change signal to the vault’s QPing topic. Other browsers fetch the encrypted update from QStorage and refresh the open popup while preserving an unfinished edit. The listener also checks periodically for missed changes. When the subscription is unavailable, the browser checks QStorage every 20 seconds. **Sync now** checks immediately.

How two computers editing at the same moment are handled depends on the storage:

- If QStorage enforces conditional writes, the popup shows **Synced** and edits made at the same time are merged.
- If it does not, the popup shows **Backed up to the cloud**. A save is refused, not overwritten, if another computer saved a moment earlier; the other change loads within a few seconds and you make yours again.

QVault checks which case applies on its own; there is nothing to choose.

## One-time codes and notes

An entry can hold the setup key for one-time codes (the six digits a website asks for as a second step) and a free-text note.

- **Add a code:** when a website shows a QR code for an authenticator app, choose its "can't scan" or "enter the key by hand" option and paste that key, or the whole `otpauth://` link, into **One-time code setup key**. QVault does not scan QR codes.
- **Use it:** open the entry to see the current code with the seconds it has left, or choose **Copy code** in the entry's ⋯ menu. The setup key itself is never shown again; it leaves the vault only in a CSV export.
- **Notes** are shown without the passkey check, so keep secrets in the password field.

A copied code or password is cleared from the clipboard 30 seconds later (see **Clipboard** below).

Keeping the password and the one-time code in the same vault is convenient, but then the code no longer protects you if the vault itself is opened by someone else. For your most important accounts a separate authenticator or a security key is the stronger choice.

Both fields sync like the rest of an entry. A computer still running a QVault older than 0.58.0 does not know them and drops them from an entry it edits, so update all your computers first.

## Protected entries

Normally an unlocked vault holds every password in memory until it locks. For the entries that matter most (your bank, your e-mail, your work account) tick **Ask for the passkey every time this password is used** in the editor. Such a password stays sealed while QVault is unlocked. Filling or showing it opens the small passkey window, and the password is opened for that one use.

- Saving a new password for a protected entry needs no passkey. Removing the protection needs the password typed again; use **Show** first if you do not remember it.
- Protected entries are not checked for weak or reused passwords, and a login typed on the website is not compared with the saved one, because QVault cannot see the saved password without your passkey.
- The seal belongs to the vault profile: every computer and passkey of that profile can open it, a backup restores it, and **Replace this vault's keys** seals the entries again under the new keys.

What this is for: if something on your computer reads QVault's memory while the vault is unlocked, it gets the ordinary entries, but of the protected ones only those you used while it was watching. What it does not do: a password you fill is on the page, where the page and anything controlling your browser can read it.

## Phishing warning

When you open the Q button or the QVault popup on a website you have no saved login for, QVault compares its address with the addresses of your saved logins. If it resembles one without being it (a letter swapped for a look-alike such as `paypa1.com`, one letter off, the real name used as the beginning of another address such as `paypal.com.secure-login.net`, or as a word in another name such as `paypal-login.com`), it says which saved site the address resembles, and the Q panel offers nothing to fill or save there.

The comparison runs on your computer against your own saved addresses; no list is downloaded and nothing is sent. It can be wrong both ways: a company's own second address (for example another country's ending) is also named, and a fake address that resembles nothing you saved is not. A saved login is only ever filled on the exact website it was saved for, with or without this warning. The question whether to save a login you typed and sent yourself still appears on such a page; read the address before you answer it.

## Password health

The list marks entries whose password is **weak** (short, well known, repetitive, or with too little variety for its length) or **reused** (another entry has the same password). When there are any, a button beside the entry count shows how many; it narrows the list to them. Open such an entry, generate a new password, and change it on the website.

The check runs inside the vault on your computer. QVault does not look passwords up in breach databases, because that would mean sending something derived from them to a service.

## Keyboard shortcuts

| Shortcut | What it does |
|---|---|
| `Ctrl+Shift+Y` (Mac: `Cmd+Shift+Y`) | Opens QVault, like a click on the toolbar icon. |
| `Ctrl+Shift+L` (Mac: `Cmd+Shift+L`) | Fills the saved login on the open website. With several saved logins, or none, the small QVault window opens so you choose. When QVault is locked the unlock window opens; press the shortcut again afterwards. |

QVault never sends the form; you press Enter yourself. If another extension already uses one of these keys, the browser leaves QVault's unset. Set or change them on `chrome://extensions/shortcuts`.

## Clipboard

When you copy a password (in the window that shows it) or a one-time code, QVault clears the clipboard 30 seconds later, also when its windows are closed by then. For this it has the `clipboardWrite` permission. It has no permission to read the clipboard, so it cannot check whether the copied text is still there: whatever is on the clipboard at that moment is cleared. If that gets in your way, turn it off in the popup under **Settings** → **Clear the clipboard 30 s after copying**.

A clipboard history kept by the operating system or by another program (Windows clipboard history, clipboard managers) is outside QVault's reach and may keep a copied password.

## Moving passwords in or out

On **Backup & restore**, under **Move passwords in or out**, with QVault unlocked:

- **Import** takes a CSV export from Chrome, Bitwarden, 1Password, LastPass, Keeper, Firefox or Safari. A login QVault already has for the same website and username is left as it is. Rows without an https website or without a password are listed and not taken; a plain http address is taken as https.
- **Export** saves every entry of the open profile with its password and note, in the layout Chrome writes, after you confirm with your passkey. When an entry has a one-time-code key, a `totp` column with `otpauth://` links is added.
- Notes and one-time-code keys are imported from the files that have them (Bitwarden, 1Password, LastPass, Keeper notes).

A CSV file is not encrypted. Delete it when you are done and empty the trash.

## Several profiles

One browser can hold up to 8 vault profiles, for example a private one and one for work. Each has its own vault, keys, passkey, recovery key and storage settings; they share only the settings of the browser itself (lock time, password options, the passkey check).

Profiles are managed on the **Setup** page, in the **Vault profiles** card: add one, rename one, choose the one to work with, or remove one that has no vault (reset it first). Lock QVault before changing profiles. A new profile has no vault yet; set one up or restore one as usual. Once there is more than one, the popup shows a **Profile** row under its header to switch between them. Only one profile is open at a time: choosing another locks the open one, and the Q button on web pages offers entries of the open profile only. Setup, Backup & restore and the unlock window say which profile they work on.

## Backups

The backup file from **Backup & restore** is your encrypted profile. Without it, or a computer that still has QVault set up, the vault in the cloud cannot be opened, even with the recovery key. Keep a copy, and download a fresh one from time to time: old cloud copies are cleaned up after 30 days, and a very old backup may point at one that is gone.

Keep the recovery key away from the backup file. Anyone holding both can open the vault.

## If a computer is lost or stolen

A computer that had the vault knows its access key and its encryption keys, protected by that computer's passkey. To shut it out, on a computer you still have:

1. Create a new access key at your storage provider. Do not delete the old one yet.
2. Lock QVault, open **Backup & restore**, then **A computer was lost or stolen**. Enter the new access key and confirm with your passkey.
3. Save the new recovery key that is shown. The vault now has new encryption keys and a new recovery key; your entries are kept.
4. Delete the old access key at your storage provider. This is what stops the lost computer from reaching the storage.
5. On each other computer you still use: reset it, then restore a new backup file with the new recovery key.

If someone may have opened the vault on the lost computer, change the passwords saved in it as well. The old encrypted copies stay in the bucket under the old profile until you delete them.

## Changing the second lock

On **Backup & restore**, under **Change the second lock**, QVault creates a new key in QKMS and saves the vault again under it. Use it to:

- add a second lock to a vault that was set up without one,
- switch from an RSA key to a BLS12-381 key,
- give QKMS its own access key, separate from the one for storage.

It works like replacing the keys after a loss: the vault moves to a new profile, so you get a **new recovery key**, the old backup files stop working for the new vault, and each of your other computers has to be reset and restored from a new backup. Your entries are kept, and no new storage access key is needed. Lock QVault first, download a backup, and keep the page open until it is done. The old QKMS key is left in place; delete it in QConsole once every computer is restored.

## Known limits

- No independent security audit. The project's own review does not replace one.
- A computer that is compromised while the vault is unlocked can read it.
- An RSA second-lock key is created with a trusted-dealer method: one party, most likely the service, holds the whole key for a moment while it is being split. A BLS12-381 second-lock key is created by both parties together and this browser keeps its own share to itself, so the service never has all of it; the service does publish all of its own creation shares, so the browser could compute the whole key while it is being created. The BLS key layer is new: a joint signature over a random value serves as the key that wraps each saved copy. Every such signature is checked in the browser against the key's public key, which the browser computed itself when the key was created, before anything is derived from it. It has been tried against the real service only through the Diagnostics check. A vault with an RSA key can be moved to a BLS key under **Change the second lock**; that move has automated tests against simulated services and has not yet been run against the real one, so download a backup first.
- QStorage and QKMS use the same access key unless you give QKMS its own (at setup or under **Change the second lock**). Whether a QConsole access key can be limited to one of the two services depends on QConsole.
- A single computer cannot be switched off from afar. After a loss, **Replace this vault's keys** moves the vault to new keys on a computer you still have; the lost one is shut out once you delete the old access key at your storage provider, and your other computers have to be restored from a new backup. The QKMS key of the second lock is kept unless you also change the second lock.
- Unused QKMS keys from failed setups are not deleted automatically.
- Iframes and ambiguous login forms are not filled.
- Tested on one browser and operating system. The second lock and a second computer have automated tests against simulated services, and the Q button is tested in a real browser against a stand-in website; Against the real services only vault setup, unlock, saving and syncing between two computers were tried by hand.

## Permissions

The extension itself may contact only `qkms.quilibrium.com` and `qstorage.quilibrium.com`. Website access is optional and off until you turn it on. The Firefox build also declares `https://qvault.invalid/*` solely as the reserved WebAuthn RP ID; that address is not a service and is excluded from network connections by the content security policy.

Your access key needs GetObject, PutObject and ListBucket on the bucket, and CreateBucket if QVault should create it. DeleteObject is needed only for the automatic cleanup of old copies; without it nothing is deleted and nothing fails. No public access is needed. For the second lock the key must be allowed to create and use QKMS keys.

## Build and tests

Node 24 and npm are used for local development. Prebuilt JS/WASM is included, so loading the extension does not require building.

```sh
npm ci
npm run build
node build-tests.mjs
npm test            # every tests/*-smoke.mjs; the groups below run subsets
npm run test:sync
npm run test:profile
npm run test:browser
npm run test:rsa
npm run test:channel
npm run test:prepare
```

Tests use fictional credentials and generated test material. They must never load a real browser profile, cloud secret, vault or keyshare. `build/build-wasm.sh` and `build/build-rust.sh` rebuild the optional WASM dependencies (the patches they need are beside them); see `THIRD-PARTY.md` for pinned upstream source/licenses and cryptographic limitations. The bundled compatibility sources are from the recorded upstream version, not a claim that every current Quilibrium release has been tested.

Chrome installation constraints: [official distribution guidance](https://developer.chrome.com/docs/extensions/how-to/distribute). A future signed store release is needed for ordinary store installation and automatic extension updates.

`npm run test:firefox` runs the generated Firefox build in a fresh headless Firefox profile. It needs Firefox 153+, geckodriver 0.37.1+ on PATH (or `GECKODRIVER`), `openssl` and `zip`; set `FIREFOX_BINARY` if Firefox is not found automatically. It uses a local HTTPS storage stand-in and a simulated PRF authenticator, exercises setup, unlock, encrypted saves, ordinary and protected website fills, the inline panel, the packaged worker/WASM, lock and reopen. A native WebAuthn probe reports its outcome separately; it does not prove physical Touch ID/PRF support. The test only patches a temporary copy and never loads a real browser profile. CI runs it separately from Chromium.

`npm run test:e2e` runs the extension in a real Chromium with a virtual passkey and a local stand-in for QStorage. `tests/e2e/vault.e2e.mjs` covers setup, unlock, saving, recovery and reset; `tests/e2e/pages.e2e.mjs` plays a whole website visit against a local stand-in site: sign-up with a generated password, filling a login, changing a password, the save and update questions after a form is sent, a login split over two pages, a login that never loads a new page, and the locked state. `tests/e2e/devices.e2e.mjs` runs two browsers as two computers on one vault: backup download, restore into a clean browser, recovery-key unlock with a new passkey, changes travelling both ways without locking, a refused near-simultaneous save and the one-minute idle lock; it waits for real timers and takes a few minutes. For that second test website access is granted and the page panel's shadow root is opened in a temporary copy of the extension, because a test cannot click the browser's permission prompt. The CI workflow in `.github/workflows/ci.yml` verifies `SHA256SUMS`, runs all tests, and fails if the committed bundles differ from a fresh build.

## License

QVault's own code is licensed under the GNU Affero General Public License, version 3 (see [LICENSE](LICENSE)). In short: you may use, study and change it, and if you pass on a changed version or run one for others, you must publish your source under the same license.

The Quilibrium SDK sources are not stored here: `npm run build` fetches them from the public fork [qcenter/qkms-sdk](https://github.com/qcenter/qkms-sdk) at one fixed commit. Those sources, and the bundles and modules built from Quilibrium code in `dist/` and `vendor/`, are not covered by that license; they belong to their authors and keep their own terms. [THIRD-PARTY.md](THIRD-PARTY.md) lists every bundled component and where it comes from.

## More

- [Third-party code and cryptographic notes](THIRD-PARTY.md)
- [Reporting a security problem](SECURITY.md)
