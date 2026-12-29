const {app,dialog}=require('electron');
const assert=require('node:assert/strict');
const {join,resolve}=require('node:path');
const fs=require('node:fs');
const {generateKeyPairSync}=require('node:crypto');
const root=process.argv[2];
app.setPath('userData',root);
app.whenReady().then(async()=>{
  const {openDesktop}=await import('../dist/desktop.js');
  const w=await openDesktop(false);
  const js=s=>w.webContents.executeJavaScript(s);
  assert.equal(await js('typeof require + typeof process'),'undefinedundefined');
  assert.equal(w.webContents.getLastWebPreferences().sandbox,true);
  const key=join(root,'private.pem'),pub=join(root,'public.pem');
  const keys=generateKeyPairSync('ed25519');
  fs.writeFileSync(key,keys.privateKey.export({format:'pem',type:'pkcs8'}));
  fs.writeFileSync(pub,keys.publicKey.export({format:'pem',type:'spki'}));
  const picks=[resolve('examples/electron-app'),resolve('examples/profiles.json'),root,key,root,key];
  dialog.showOpenDialog=async()=>({canceled:false,filePaths:[picks.shift()]});
  let confirmations=0;
  dialog.showMessageBox=async()=>({response:confirmations++});
  async function click(id,expected){
    assert.equal(await js('document.getElementById("'+id+'").disabled'),false,id);
    await js('document.getElementById("'+id+'").click()');
    for(let i=0;i<250 && await js('document.getElementById("reset").disabled');i++)
      await new Promise(r=>setTimeout(r,40));
    assert.equal(await js('document.getElementById("state").textContent'),expected,id);
  }
  await click('folder','Bekliyor');
  await click('policy','Bekliyor');
  await click('inspect','Tarama tamamlandı');
  await click('review','Önizleme hazır');
  assert.match(await js('document.querySelector("tbody").textContent'),/build-notes/);
  if(process.env.IFLA_GUI_SCREENSHOT) fs.writeFileSync(process.env.IFLA_GUI_SCREENSHOT,(await w.webContents.capturePage()).toPNG());
  await click('build','Önizleme hazır');
  assert.equal(fs.readdirSync(root).some(x=>x.startsWith('ifla-')),false);
  await click('build','İmzalandı');
  const out=await js('document.getElementById("detail").textContent');
  picks.push(out,pub,out,pub);
  await click('verify','Doğrulandı');
  fs.appendFileSync(join(out,'app','index.html'),'changed');
  await click('verify','İşlem durdu');
  assert.match(await js('document.querySelector("tbody").textContent'),/index.html/);
  app.exit(0);
}).catch(e=>{console.error(e);app.exit(1)});
