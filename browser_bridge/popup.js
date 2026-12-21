async function render(){
 const el=document.getElementById("status");
 try{
  const data=await chrome.storage.local.get("bridgeStatus");
  const s=data.bridgeStatus;
  el.textContent=s ? s.message+(s.detail?" "+s.detail:"") : "Ожидаю приложение ProxySwitcherNG.";
 }catch(e){el.textContent=String(e);}
}
document.getElementById("refresh").addEventListener("click",async()=>{
 document.getElementById("status").textContent="Обновление…";
 await chrome.runtime.sendMessage({type:"sync"});
 await render();
});
chrome.runtime.onMessage.addListener((msg)=>{if(msg.type==="status")render();});
render();
