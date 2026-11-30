import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {siteName,lookalikeOf} from '../src/lookalike.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// ---- the part of an address that names the site: the registered name with its ending, also for two-part endings
for(const [host,name] of [['paypal.com','paypal.com'],['www.paypal.com','paypal.com'],['a.b.login.example.co.uk','example.co.uk'],['shop.example.com.au','example.com.au'],['otp.hu','otp.hu'],['localhost','localhost']])assert.equal(siteName(host),name,host);
const saved=['https://www.paypal.com','https://accounts.google.com','https://github.com','https://netbank.otpbank.hu','https://example.co.uk','https://x.com'];
const check=host=>lookalikeOf('https://'+host,saved);
// ---- look-alikes of a saved site are named
for(const [host,real] of [
 ['paypa1.com','paypal.com'],['paypaI.com'.toLowerCase(),'paypal.com'],['paypall.com','paypal.com'],['paypl.com','paypal.com'],['payapl.com','paypal.com'],['paypal.co','paypal.com'],['paypal.com.secure-login.net','paypal.com'],['paypal-login.com','paypal.com'],['secure-paypal.net','paypal.com'],['login.paypal.com.evil.example','paypal.com'],
 ['g00gle.com','google.com'],['googIe.com'.toLowerCase(),'google.com'],['rnicrosoft-github.com','github.com'],['githuub.com','github.com'],['github.com.account-check.io','github.com'],['otpbank.hu.belepes.info','otpbank.hu'],['otpbamk.hu','otpbank.hu'],['examp1e.co.uk','example.co.uk'],
 ['xn--pypal-4ve.com','paypal.com'],['xn--gthub-n4a.com','github.com']])assert.equal(check(host),real,host);
// ---- the real sites, their own subdomains, and unrelated names are left alone
for(const host of ['paypal.com','www.paypal.com','checkout.paypal.com','google.com','mail.google.com','github.com','gist.github.com','otpbank.hu','example.co.uk','x.com','ax.com','xx.com','payback.de','gitlab.com','goggles.shop','wikipedia.org','hub.docker.com','pay.amazon.com','bank.hu','xn--bcher-kva.example'])assert.equal(check(host),null,host);
// a site you saved yourself is never called a look-alike of another saved one
assert.equal(lookalikeOf('https://paypa1.com',[...saved,'https://paypa1.com']),null);
// short names give too many chance matches and are not compared by spelling; odd input is no match
assert.equal(lookalikeOf('https://y.com',saved),null);assert.equal(lookalikeOf('not a url',saved),null);assert.equal(lookalikeOf('https://paypa1.com',['nonsense',null,'']),null);assert.equal(lookalikeOf('https://paypa1.com',[]),null);
{const src=read('src/lookalike.js');assert.ok(!/fetch\(|XMLHttpRequest|console\./.test(src),'compared on this computer only')}
// wiring: the page panel and the popup ask, a look-alike gets no fill and no save offer in the panel
{const inline=read('inline.js'),popup=read('popup.js'),broker=read('browser-broker.js'),runtime=read('src/vault-runtime.js');assert.match(inline,/inline-lookalike/);assert.match(popup,/send\('lookalike'/);assert.match(broker,/inline-lookalike/);assert.match(runtime,/m\.action==='lookalike'/)}
console.log('PASS LOCAL: an address that resembles a saved site (swapped or look-alike characters, one letter off, the real name as a prefix or as a word in another name, punycode) is named; the real sites, their subdomains, unrelated and very short names are left alone; everything is compared locally.');
