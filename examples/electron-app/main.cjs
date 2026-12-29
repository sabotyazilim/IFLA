const { app, BrowserWindow } = require('electron');
const path = require('node:path');

app.whenReady().then(async () => {
  const window = new BrowserWindow({ show: false, webPreferences: { contextIsolation: true, sandbox: true } });
  await window.loadFile(path.join(__dirname, 'index.html'));
  const result = await window.webContents.executeJavaScript('document.querySelector("#result").textContent');
  console.log(`IFLA_EXAMPLE:${result}`);
  app.exit(result === 'Electron application ready' ? 0 : 1);
}).catch((error) => {
  console.error(error);
  app.exit(1);
});
