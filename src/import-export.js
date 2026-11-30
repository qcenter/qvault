// Moving passwords in and out as CSV, the format every password manager exports and imports.
// A CSV file holds the passwords as plain text; nothing here stores or logs what it reads.
const MAX_ROWS=2000,MAX_FIELD=4096;
// RFC 4180: fields in double quotes may hold commas, line breaks and doubled quotes.
export function parseCsv(text){
 if(typeof text!=='string')throw Error('This is not a valid CSV file.');if(text.charCodeAt(0)===0xFEFF)text=text.slice(1);
 const rows=[];let row=[],field='',quoted=false,started=false;
 for(let i=0;i<text.length;i++){const c=text[i];
  if(quoted){if(c==='"'){if(text[i+1]==='"'){field+='"';i++}else quoted=false}else field+=c;continue}
  if(c==='"'&&field===''){quoted=true;started=true}
  else if(c===','){row.push(field);field='';started=true}
  else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;if(started||field!==''||row.length){row.push(field);rows.push(row)}row=[];field='';started=false}
  else{field+=c;started=true}}
 if(quoted)throw Error('This is not a valid CSV file.');if(started||field!==''||row.length){row.push(field);rows.push(row)}
 return rows;
}
const COLUMNS={url:['url','login_uri','website','website address','web site','login url','uri','location'],username:['username','login_username','user name','login','email','user'],password:['password','login_password','pass'],title:['name','title','account'],note:['note','notes','extra','comments'],totp:['login_totp','otpauth','totp','otp','one-time password']};
// The website an entry belongs to: its address without the page. Plain http is taken as https; a bare name gets https.
function website(value){let text=String(value||'').trim();if(!text)return null;text=text.split(/[,\s]/)[0];if(/^http:\/\//i.test(text))text='https://'+text.slice(7);else if(!/^[a-z][a-z0-9+.-]*:/i.test(text)&&/^[^/\s]+\.[^/\s]+/.test(text))text='https://'+text;
 try{const u=new URL(text);return u.protocol==='https:'&&u.hostname.includes('.')?u.origin:null}catch{return null}}
// Returns {entries:[{title,url,username,password,note?,totp?}], rejected:[{title,reason}]}; a rejected row never carries its password.
// totp is the one-time-code setup key or otpauth link as the file has it; the vault checks it when it imports.
export function readPasswordCsv(text){
 const rows=parseCsv(text);if(!rows.length)throw Error('This file has no rows.');
 const header=rows[0].map(h=>h.trim().toLowerCase()),at=Object.fromEntries(Object.entries(COLUMNS).map(([field,names])=>[field,names.map(n=>header.indexOf(n)).find(i=>i>=0)??-1]));
 // Keeper writes no header row: Folder, Title, Login, Password, Website Address, Notes, … in that order. It is taken as such
 // when no known column name is found and the fifth column holds website addresses.
 let data=rows.slice(1);
 if(at.password<0){const sites=rows.filter(r=>r.length>=5&&website(r[4])).length;if(!sites||rows.some(r=>r.length<5))throw Error('This file has no password column. Export the passwords as CSV from the other password manager.');Object.assign(at,{title:1,username:2,password:3,url:4,note:5});data=rows}
 const body=data.filter(r=>r.some(v=>v.trim()!==''));if(!body.length)throw Error('This file has no rows.');if(body.length>MAX_ROWS)throw Error('This file has more than '+MAX_ROWS+' rows.');
 const entries=[],rejected=[],cell=(row,i)=>i>=0?String(row[i]??''):'';
 for(const row of body){const url=website(cell(row,at.url)),password=cell(row,at.password),username=cell(row,at.username),named=cell(row,at.title).trim();let host='';try{host=url?new URL(url).hostname:''}catch{}
  const title=(named||host||'(no name)').slice(0,MAX_FIELD);
  if(!url){rejected.push({title,reason:'no website address'});continue}
  if(!password){rejected.push({title,reason:'no password'});continue}
  if(password.length>MAX_FIELD||username.length>MAX_FIELD){rejected.push({title,reason:'too long'});continue}
  const note=cell(row,at.note).slice(0,MAX_FIELD),totp=cell(row,at.totp).trim();
  entries.push({title,url,username,password,...(note?{note}:{}),...(totp&&totp.length<=512?{totp}:{})})}
 return {entries,rejected};
}
const quote=value=>{const text=String(value??'');return /[",\r\n]/.test(text)?'"'+text.replace(/"/g,'""')+'"':text};
// The column layout Chrome writes, which the other managers also read.
// One-time-code keys go in a sixth column (otpauth links), added only when an entry has one.
export function passwordCsv(entries){const codes=entries.some(e=>e.totp);return 'name,url,username,password,note'+(codes?',totp':'')+'\r\n'+entries.map(e=>[e.title,e.url,e.username,e.password,e.note||'',...(codes?[e.totp||'']:[])].map(quote).join(',')+'\r\n').join('')}
