// A copied password or one-time code is taken off the clipboard again after 30 seconds.
// This runs in the offscreen page, which stays alive after the popup closes. It only writes: QVault has no permission to read
// the clipboard, so it cannot tell whether the copied text is still there, and whatever is on the clipboard then is replaced by nothing.
export const CLEAR_AFTER_MS=30000;
export function clipboardCleaner({document,setTimer=(f,ms)=>setTimeout(f,ms),clearTimer=id=>clearTimeout(id),delay=CLEAR_AFTER_MS}){
 let timer=null;
 // An offscreen page has no focus, so the asynchronous clipboard API is not available to it; the copy command is.
 // The copy listener puts an empty text on the clipboard; the selected space is only there so that the command runs.
 const clearNow=()=>{timer=null;const field=document.createElement('textarea'),empty=e=>{e.clipboardData.setData('text/plain','');e.preventDefault()};field.value=' ';
  document.body.append(field);document.addEventListener('copy',empty);try{field.select();return document.execCommand('copy')===true}catch{return false}finally{document.removeEventListener('copy',empty);field.remove()}};
 return {schedule(){if(timer!==null)clearTimer(timer);timer=setTimer(clearNow,delay);return {clearAfter:delay/1000}},cancel(){if(timer!==null)clearTimer(timer);timer=null},pending:()=>timer!==null,clearNow};
}
