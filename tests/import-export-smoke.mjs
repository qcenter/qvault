import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {parseCsv,readPasswordCsv,passwordCsv} from '../src/import-export.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// ---- reading CSV text: quotes, commas and line breaks inside fields, both line endings, a byte-order mark
assert.deepEqual(parseCsv('﻿a,b,c\r\n1,"two, with comma","three ""quoted"""\n4,"line\nbreak",\n'),[['a','b','c'],['1','two, with comma','three "quoted"'],['4','line\nbreak','']]);
assert.deepEqual(parseCsv(''),[]);assert.throws(()=>parseCsv('a,b\n"open'),/not a valid CSV/);
// ---- the exports of the common password managers, all fictional
const cases={
 chrome:'name,url,username,password,note\nExample,https://example.test/login,alice,FICTIONAL-1,\n',
 bitwarden:'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Example,,,0,"https://example.test/login,https://other.test",alice,FICTIONAL-1,\n,,note,A note,,,0,,,,\n',
 onepassword:'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nExample,https://example.test/login,alice,FICTIONAL-1,,false,false,,\n',
 lastpass:'url,username,password,totp,extra,name,grouping,fav\nhttps://example.test/login,alice,FICTIONAL-1,,,Example,,0\n',
 firefox:'"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n"https://example.test","alice","FICTIONAL-1",,"https://example.test","{x}","1","2","3"\n',
 safari:'Title,URL,Username,Password,Notes,OTPAuth\nExample (alice),https://example.test/login,alice,FICTIONAL-1,,\n',
 // Keeper: its own column names when the file has a header row, and the same order without one
 keeperNamed:'Folder,Title,Login,Password,Website Address,Notes,Shared Folder,Custom Fields\nWork,Example,alice,FICTIONAL-1,https://example.test/login,,,\n',
 keeperBare:'Work,Example,alice,FICTIONAL-1,https://example.test/login,a note,,\n'};
for(const [name,text] of Object.entries(cases)){const r=readPasswordCsv(text);assert.equal(r.entries.length,1,name);const e=r.entries[0];assert.equal(e.url,'https://example.test',name+': the website is kept as its address without the page');assert.equal(e.username,'alice',name);assert.equal(e.password,'FICTIONAL-1',name);assert.ok(e.title.length>0,name)}
assert.equal(readPasswordCsv(cases.firefox).entries[0].title,'example.test','no title column: the site name is used');assert.equal(readPasswordCsv(cases.bitwarden).rejected.length,1,'the note without a login is reported, not imported');
// ---- rows that cannot become an entry are listed with the reason; plain http is taken as https; a bare site name gets https
{const r=readPasswordCsv('name,url,username,password\nOld,http://old.test/a,u,FICTIONAL-2\nBare,bare.test,u,FICTIONAL-3\nApp,android://com.example.app/,u,FICTIONAL-4\nNo site,,u,FICTIONAL-5\nNo password,https://nopw.test,u,\nBad,https://,u,FICTIONAL-6\n');
 assert.deepEqual(r.entries.map(e=>e.url),['https://old.test','https://bare.test']);assert.deepEqual(r.rejected.map(x=>[x.title,x.reason]),[['App','no website address'],['No site','no website address'],['No password','no password'],['Bad','no website address']]);
 assert.ok(!JSON.stringify(r.rejected).includes('FICTIONAL'),'a rejected row is reported without its password')}
// Keeper without a header row: every row is data, the first one included; rows without a website are still reported
{const r=readPasswordCsv(',First,u1,FICTIONAL-8,https://first.test,,,\nFolder,Second,u2,FICTIONAL-9,second.test/login,note,,\n,Wifi,,FICTIONAL-10,,,,\n');assert.deepEqual(r.entries,[{title:'First',url:'https://first.test',username:'u1',password:'FICTIONAL-8'},{title:'Second',url:'https://second.test',username:'u2',password:'FICTIONAL-9',note:'note'}]);assert.deepEqual(r.rejected,[{title:'Wifi',reason:'no website address'}])}
// ---- notes and one-time-code keys come along where the file has them
{const b=readPasswordCsv('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Example,"two\nlines",,0,https://example.test,alice,FICTIONAL-1,otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ\n').entries[0];assert.equal(b.note,'two\nlines');assert.equal(b.totp,'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ');
 const o=readPasswordCsv('Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nExample,https://example.test,alice,FICTIONAL-1,GEZDGNBVGY3TQOJQ,false,false,,hello\n').entries[0];assert.equal(o.note,'hello');assert.equal(o.totp,'GEZDGNBVGY3TQOJQ');
 const l=readPasswordCsv('url,username,password,totp,extra,name,grouping,fav\nhttps://example.test,alice,FICTIONAL-1,GEZDGNBVGY3TQOJQ,lp note,Example,,0\n').entries[0];assert.equal(l.note,'lp note');assert.equal(l.totp,'GEZDGNBVGY3TQOJQ');
 assert.equal(readPasswordCsv(cases.keeperBare).entries[0].note,'a note');assert.deepEqual(Object.keys(readPasswordCsv(cases.chrome).entries[0]).sort(),['password','title','url','username'],'nothing is added when the file has none');
 assert.equal(readPasswordCsv('name,url,username,password,note\nA,https://a.test,u,p,'+'n'.repeat(5000)+'\n').entries[0].note.length,4096,'an overlong note is cut, the login is still taken');
 const entries=[{title:'A',url:'https://a.test',username:'u',password:'p',note:'line 1\nline 2',totp:'otpauth://totp/A%3Au?secret=GEZDGNBVGY3TQOJQ'},{title:'B',url:'https://b.test',username:'',password:'q'}],text=passwordCsv(entries);
 assert.ok(text.startsWith('name,url,username,password,note,totp\r\n'),'the code column appears only when an entry has a key');assert.deepEqual(readPasswordCsv(text).entries,entries)}
// a file with neither known column names nor that shape is refused
assert.throws(()=>readPasswordCsv('a,b,c,d,e\n1,2,3,4,5\n'),/no password column/);
assert.throws(()=>readPasswordCsv('a,b\n1,2\n'),/no password column/);assert.throws(()=>readPasswordCsv('name,url,username,password\n'),/no rows/);
assert.throws(()=>readPasswordCsv('name,url,username,password\n'+'x,https://a.test,u,p\n'.repeat(2001)),/more than 2000 rows/);
// ---- export: the format Chrome and most managers read, and it reads back unchanged, awkward characters included
{const entries=[{title:'Comma, "quote"',url:'https://a.test',username:'u\nline',password:'p,"x"\r\n=1+1'},{title:'B',url:'https://b.test',username:'',password:'FICTIONAL-7'}];const text=passwordCsv(entries);
 assert.ok(text.startsWith('name,url,username,password,note\r\n'));assert.deepEqual(readPasswordCsv(text).entries,entries);assert.equal(passwordCsv([]),'name,url,username,password,note\r\n')}
// ---- wiring: only the Backup & restore page may ask for import and export; export needs the passkey or recovery key again
const broker=read('browser-broker.js');assert.ok(broker.includes('function managerSource('));assert.ok(broker.includes("recovery.html"));
const manager=broker.slice(broker.indexOf('async function manager('),broker.indexOf('async function inline('));assert.ok(manager.includes("'import'")&&manager.includes("'export'"));
for(const part of [broker.slice(broker.indexOf('async function popup('),broker.indexOf('async function manager(')),broker.slice(broker.indexOf('async function inline('))])assert.ok(!/action:'(import|export)'/.test(part),'no other source reaches import or export');
const runtime=read('src/vault-runtime.js');assert.match(runtime,/m\.action==='export'[^\n]*withSecret\(/,'export proves the passkey or recovery key against the saved profile');assert.match(runtime,/async withSecret\(m,fn\)\{[^\n]*\n[^\n]*await openProfile\(record,secret\)/,'and that proof opens the saved profile with the secret');
const html=read('recovery.html');for(const id of ['import-file','import-status','export-csv','export-status'])assert.ok(html.includes('id="'+id+'"'),id);assert.match(html,/not encrypted/i);
console.log('PASS LOCAL: CSV text is parsed with quotes, commas and line breaks; the exports of Chrome, Bitwarden, 1Password, LastPass, Firefox, Safari and Keeper (with or without a header row) are read; rows without a website or password are listed without their password; the export reads back unchanged; only the Backup & restore page reaches import and export, and export needs the passkey again.');
