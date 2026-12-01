const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { handleApi, markOverdue } = require('./lib/api-handler');

const root = __dirname;
const port = Number(process.env.PORT || 3014);
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml' };

http.createServer(async (req,res)=>{
  const url=new URL(req.url,`http://${req.headers.host}`);
  if(url.pathname.startsWith('/api/'))return handleApi(req,res,url);
  const requested=url.pathname==='/'?'index.html':url.pathname.replace(/^\/+/,''),file=path.resolve(root,requested);
  if(!file.startsWith(root+path.sep)&&file!==path.join(root,'index.html')){res.writeHead(403).end('Forbidden');return}
  fs.readFile(file,(error,content)=>{if(error){res.writeHead(error.code==='ENOENT'?404:500).end('Not found');return}res.writeHead(200,{'Content-Type':types[path.extname(file)]||'application/octet-stream','X-Content-Type-Options':'nosniff'});res.end(content)});
}).listen(port,'127.0.0.1',()=>console.log(`MECF server running at http://localhost:${port}`));

markOverdue();
setInterval(markOverdue,60*60*1000).unref();
