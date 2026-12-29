import { BrowserWindow, dialog, ipcMain, utilityProcess, type OpenDialogOptions } from 'electron';
import { basename, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';

const assets=fileURLToPath(new URL('../desktop/',import.meta.url));
const entry=pathToFileURL(join(assets,'index.html')).href;
type Action='folder'|'file'|'policy'|'inspect'|'review'|'build'|'verify'|'reset';
type Job={ kind:'inspect'|'review'|'build'|'verify'; input:string; policy:string; out?:string; key?:string; planId?:string };
type Result={ allowed?:boolean; planId?:string; [name:string]:unknown };

function run(job:Job):Promise<Result> {
  return new Promise((resolve,reject)=>{
    const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^(IFLA_|NODE_OPTIONS$|NODE_PATH$|ELECTRON_RUN_AS_NODE$)/i.test(k)));
    const child=utilityProcess.fork(fileURLToPath(new URL('./desktop-job.js',import.meta.url)),[],{env,stdio:'ignore'});
    const timer=setTimeout(()=>{ reject(new Error('timeout')); child.kill(); },120000);
    child.once('exit',()=>{ clearTimeout(timer); reject(new Error('worker stopped')); });
    child.once('message',message=>{
      clearTimeout(timer);
      if (message.ok) resolve(message.result);
      else reject(new Error('job failed'));
      child.kill();
    });
    child.once('spawn',()=>child.postMessage(job));
  });
}

export async function openDesktop(show=true) {
  const win=new BrowserWindow({width:1100,height:780,minWidth:840,minHeight:650,show:false,
    backgroundColor:'#f5f6fa',title:'IFLA',autoHideMenuBar:true,
    webPreferences:{sandbox:true,contextIsolation:true,nodeIntegration:false,webSecurity:true,webviewTag:false,
      preload:join(assets,'preload.cjs'),partition:'ifla-local-'+randomUUID()}});
  win.removeMenu();
  win.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  win.webContents.on('will-navigate',event=>event.preventDefault());
  win.webContents.session.setPermissionRequestHandler((_wc,_name,reply)=>reply(false));
  win.webContents.session.setPermissionCheckHandler(()=>false);
  win.webContents.session.webRequest.onBeforeRequest((details,reply)=>reply({cancel:!details.url.startsWith('file:')}));
  const pick=async(title:string,folder=false)=>{
    const properties:OpenDialogOptions['properties']=[folder?'openDirectory':'openFile'];
    const result=await dialog.showOpenDialog(win,{title,properties});
    return result.canceled ? undefined : result.filePaths[0];
  };
  let input='',policy='',planId='',busy=false;
  ipcMain.handle('ifla:action',async(event,action:Action)=>{
    if (busy || event.sender!==win.webContents || event.senderFrame!==win.webContents.mainFrame || event.senderFrame.url!==entry) return {error:true};
    busy=true;
    try {
      if (action==='reset') { input=policy=planId=''; return {reset:true}; }
      if (action==='folder' || action==='file' || action==='policy') {
        const path=await pick(action==='policy'?'Politika dosyası seçin':'Kaynak seçin',action==='folder');
        if (!path) return {cancelled:true};
        if (action==='policy') policy=path;
        else input=path;
        planId='';
        return {selection:true,input:input && basename(input),policy:policy && basename(policy)};
      }
      if (action==='verify') {
        const out=await pick('İmzalı çıktı dizinini seçin',true);
        const key=out && await pick('Güvenilir Ed25519 açık anahtarını seçin');
        if (!out || !key) return {cancelled:true};
        planId='';
        return await run({kind:'verify',out,key,input:'',policy:''});
      }
      if (!input) throw new Error();
      if (action==='inspect') { planId=''; return await run({kind:'inspect',input,policy}); }
      if (!policy) throw new Error();
      if (action==='review') {
        planId='';
        const result=await run({kind:'review',input,policy});
        if (result.allowed && result.planId && Number(result.count)<=500) planId=result.planId;
        return result;
      }
      if (action==='build' && planId) {
        const parent=await pick('Yeni imzalı kopyanın üst dizinini seçin',true);
        const key=parent && await pick('Paket dışındaki Ed25519 özel anahtarını seçin');
        if (!parent || !key) return {cancelled:true};
        const out=join(parent,'ifla-'+planId.slice(0,12));
        const choice=await dialog.showMessageBox(win,{type:'question',buttons:['Vazgeç','İmzala'],defaultId:0,cancelId:0,
          message:'Önizlenen paketi imzala',detail:[input,policy,out,planId].join('\n')});
        if (choice.response!==1) return {cancelled:true};
        const approved=planId;
        planId='';
        return await run({kind:'build',input,policy,key,out,planId:approved});
      }
      throw new Error();
    } catch { planId=''; return {error:true}; }
    finally { busy=false; }
  });
  win.once('closed',()=>ipcMain.removeHandler('ifla:action'));
  await win.loadURL(entry);
  if (show) win.show();
  return win;
}
