'use strict';
const el=id=>document.getElementById(id);
let input=false,policy=false,approved=false,busy=false;
const messages={added:'Eklendi',removed:'Çıkarılacak',modified:'Değişecek',missing:'Eksik',changed:'Değiştirildi',
  'sensitive-comment':'Hassas yorum','private-key':'Özel anahtar','plaintext-secret':'Olası sır','embedded-source':'Gömülü kaynak',
  'denyPath':'Yasaklı yol','denyFormat':'Yasaklı biçim','serverOnly':'Sunucuya özel içerik'};
function controls() {
  for(const button of document.querySelectorAll('button')) button.disabled=busy ||
    (button.id==='inspect' && !input) || (button.id==='review' && !(input&&policy)) || (button.id==='build' && !approved);
}
function display(r={}) {
  approved=r.allowed===true && r.count<=500;
  const bad=r.error || r.allowed===false || r.valid===false;
  const status=el('state');
  const labels={inspect:'Tarama tamamlandı',build:'İmzalandı',review:'Önizleme hazır',verify:'Doğrulandı'};
  status.className=bad?'bad':r.kind && r.kind!=='inspect'?'good':'';
  status.textContent=bad?'İşlem durdu':labels[r.kind]||'Bekliyor';
  el('files').textContent=r.files??'—';
  el('bytes').textContent=r.bytes==null?'—':r.bytes<1024?r.bytes+' B':(r.bytes/1024).toLocaleString('tr-TR',{maximumFractionDigits:1})+' KiB';
  el('count').textContent=r.count??'—';
  el('detail').textContent=r.error?'İşlem tamamlanamadı. Girdileri, anahtarı ve hedefi kontrol edip yeniden önizleyin.':
    r.valid===false?'Dosyalar imzalı listeyle eşleşmiyor.':r.allowed===false?'Politika yayını engelledi.':
    r.out|| (r.planId?'Plan kimliği · '+r.planId:'');
  if(r.count>500) el('detail').textContent+=' İlk 500 kayıt gösteriliyor. Tüm kayıtları incelemek ve imzalamak için CLI kullanın.';
  const body=document.querySelector('tbody');
  body.replaceChildren();
  for(const item of r.items??[]) {
    const row=body.insertRow();
    const code=item.reason||item.kind;
    row.insertCell().textContent=item.path;
    row.insertCell().textContent=(messages[code]||code)+(item.plugin?' · '+item.plugin:'');
  }
  el('empty').hidden=!!r.items?.length;
  el('empty').textContent=r.kind?'Başka kayıt yok.':r.error?'':input?'Taramayı veya önizlemeyi başlatın.':'Bir klasör veya dosya seçerek başlayın.';
}
for(const button of document.querySelectorAll('button')) button.addEventListener('click',async()=>{
  if(busy) return;
  busy=true;
  controls();
  const old=el('state').textContent;
  el('state').textContent='İşleniyor…';
  try {
    const r=await window.ifla[button.id]();
    if(r.cancelled){el('state').textContent=old;return;}
    if(r.selection||r.reset){
      input=!!r.input; policy=!!r.policy;
      el('input').textContent=r.input||'Kaynak seçilmedi';
      el('policyName').textContent=r.policy||'Politika seçilmedi';
    }
    display(r);
  } catch { display({error:true}); }
  finally {busy=false;controls();}
});
controls();
