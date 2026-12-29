import { execFile } from 'node:child_process';
import { randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { assertSafeDirectory, readRegularFile } from './core-fs.js';
import { initializeVault, listKeys, type Vault } from './security.js';

async function dpapi(data: Buffer, operation: 'Protect' | 'Unprotect') {
  if (process.platform !== 'win32') throw new Error('Windows DPAPI required');
  const system = process.env.SystemRoot!;
  const exe = join(system,'System32','WindowsPowerShell','v1.0','powershell.exe');
  // No secret bytes or user-provided code in process arguments or environment.
  const code = [
    "$ErrorActionPreference='Stop'",
    'Add-Type -AssemblyName System.Security',
    '$data=[Convert]::FromBase64String([Console]::In.ReadToEnd())',
    '$result=[Security.Cryptography.ProtectedData]::'+operation+'($data,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Console]::Out.Write([Convert]::ToBase64String($result))',
  ].join(';');
  return new Promise<Buffer>((resolve,reject)=>{
    const failed = () => reject(new Error('DPAPI key operation failed for this user'));
    const child = execFile(exe,['-NoLogo','-NoProfile','-NonInteractive','-Command',code],{
      windowsHide:true,timeout:15000,maxBuffer:16384,encoding:'utf8',
      env:{SystemRoot:system,windir:system,TEMP:process.env.TEMP,TMP:process.env.TMP,USERPROFILE:process.env.USERPROFILE},
    }, (err, stdout) => {
      if (err || !/^[a-zA-Z0-9+/]+={0,2}$/.test(stdout)) return failed();
      const result = Buffer.from(stdout,'base64');
      if (operation === 'Unprotect' ? result.length !== 32 : result.length <= 32) return failed();
      resolve(result);
    });
    child.stdin!.on('error',failed);
    child.stdin!.end(data.toString('base64'));
  });
}

function tag(secret:Buffer,blob:Buffer) {
  return createHmac('sha256',secret).update('ifla-dpapi-v1').update(blob).digest();
}
async function protect(secret:Buffer) {
  const blob = await dpapi(secret,'Protect');
  return Buffer.concat([tag(secret,blob),blob]);
}
async function unprotect(envelope:Buffer) {
  if (envelope.length <= 64) throw new Error('Invalid DPAPI envelope');
  const blob=envelope.subarray(32);
  const key=await dpapi(blob,'Unprotect');
  if (!timingSafeEqual(tag(key,blob),envelope.subarray(0,32))) {
    key.fill(0);
    throw new Error('Invalid DPAPI binding');
  }
  return key;
}

export function windowsVault(directory: string): Vault {
  const root = assertSafeDirectory(directory);
  return { directory: root, masterKey: async () => unprotect(readRegularFile(join(root,'master.dpapi'),8192)) };
}

export async function initializeWindowsVault(directory: string) {
  const root = assertSafeDirectory(directory);
  if (existsSync(join(root,'vault.sqlite'))) throw new Error('Vault already exists');
  const secret = randomBytes(32);
  try {
    const blob = await protect(secret);
    const check = await unprotect(blob);
    try { if (!secret.equals(check)) throw new Error('DPAPI round trip failed'); }
    finally { check.fill(0); }
    await writeFile(join(root,'master.dpapi'),blob,{flag:'wx',mode:0o600});
    return await initializeVault({ directory: root, masterKey:async()=>secret });
  } finally { secret.fill(0); }
}

// Add an account-bound copy only after authenticating the existing vault.
export async function bindWindowsVault(vault:Vault) {
  const directory = assertSafeDirectory(vault.directory);
  const key = Buffer.from(await vault.masterKey());
  try {
    const {active} = await listKeys({ directory,masterKey:async()=>key });
    const blob = await protect(key);
    await writeFile(join(directory,'master.dpapi'),blob,{flag:'wx',mode:0o600});
    return {active};
  } finally { key.fill(0); }
}
