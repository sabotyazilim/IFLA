const { app } = require('electron');
app.whenReady().then(async () => {
  const { openDesktop } = await import('../dist/desktop.js');
  await openDesktop();
}).catch(() => { console.error('IFLA desktop could not start'); app.exit(1); });
app.on('window-all-closed', () => app.quit());
