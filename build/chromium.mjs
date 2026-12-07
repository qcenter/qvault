import path from 'node:path';
import {buildDesktopPackage} from './desktop-package.mjs';

buildDesktopPackage(path.resolve(process.argv[2]||'artifacts/chromium'),manifest=>manifest,'Chromium');
