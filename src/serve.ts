import { createServer } from 'node:http';
import { join } from 'node:path';
import { once } from 'node:events';
import { pipeline } from 'node:stream';
import { assertSafeDirectory, openRegularFile, physicalFs } from './core-fs.js';

const route=/^\/(?:metadata\/(?:root|targets|timestamp|snapshot)\.json|targets\/(?:manifest\.(?:json|sig)|[a-f0-9]{64}))$/;

export async function serveRepository(directory:string, port=0) {
  if(!Number.isInteger(port) || port<0 || port>65535) throw new Error('Invalid port');
  const root=assertSafeDirectory(directory);
  for(const folder of ['metadata','targets']) assertSafeDirectory(join(root,folder));
  const server=createServer({headersTimeout:10000,requestTimeout:15000},(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    if(req.method!=='GET' && req.method!=='HEAD'){
      res.writeHead(405,{Allow:'GET, HEAD'}).end();
      return;
    }
    if(!req.url || !route.test(req.url)){res.writeHead(404).end();return;}
    let pending:number|undefined;
    try {
      const {fd,opened,absolute}=openRegularFile(join(root,req.url.slice(1)));
      pending=fd;
      if(opened.nlink!==1) throw new Error('Linked target');
      res.setHeader('Content-Type',req.url.endsWith('.json')?'application/json':'application/octet-stream');
      res.setHeader('Content-Length',opened.size);
      if(req.method==='HEAD' || !opened.size){res.end();return;}
      const source=physicalFs.createReadStream(absolute,{fd,autoClose:true,end:opened.size-1});
      pending=undefined;
      pipeline(source,res,err=>{if(err) res.destroy()});
    } catch {
      if(!res.headersSent) res.writeHead(404,{'Content-Length':0}).end();
      else res.destroy();
    } finally {
      if(pending!==undefined) physicalFs.closeSync(pending);
    }
  });
  server.maxConnections=64;
  server.setTimeout(30000,socket=>socket.destroy());
  server.listen(port,'127.0.0.1');
  await once(server,'listening');
  return server;
}
