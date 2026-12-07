import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const scratch = mkdtempSync(path.join(tmpdir(), 'qvault-packages-'));
try {
  for (const browser of ['chromium', 'firefox', 'safari']) {
    const folder = path.join(scratch, browser);
    execFileSync(process.execPath, [path.join(root, 'build', browser + '.mjs'), folder]);
    const read = name => readFileSync(path.join(folder, name), 'utf8');
    const manifest = JSON.parse(read('manifest.json'));
    const chromium = browser === 'chromium';
    assert.equal(manifest.manifest_version, chromium ? 3 : 2);
    if (chromium) assert.deepEqual(manifest, JSON.parse(readFileSync(path.join(root, 'manifest.json'), 'utf8')));
    assert.equal(Boolean(manifest.browser_specific_settings?.gecko), browser === 'firefox');

    const action = chromium ? manifest.action : manifest.browser_action;
    const background = chromium ? manifest.background.service_worker : manifest.background.page;
    const files = [action.default_popup, background, ...Object.values(action.default_icon), ...Object.values(manifest.icons)];
    for (const page of [action.default_popup, chromium ? 'offscreen.html' : background]) {
      for (const [, script] of read(page).matchAll(/<script\b[^>]*\bsrc="([^"]+)"/g)) {
        files.push(script);
      }
    }
    for (const file of files) assert.ok(existsSync(path.join(folder, file)), browser + ' package missing ' + file);
  }
  console.log('PASS LOCAL: all three desktop packages build with their manifests, icons, popup and background entry points.');
} finally {
  rmSync(scratch, {recursive: true, force: true});
}
