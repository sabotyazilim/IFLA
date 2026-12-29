const { contextBridge, ipcRenderer } = require('electron');
const commands=['folder','file','policy','inspect','review','build','verify','reset'];
contextBridge.exposeInMainWorld('ifla', Object.fromEntries(commands.map(name=>[name,()=>ipcRenderer.invoke('ifla:action',name)])));
