// HTTP/2 server push + CONNECT test server (plain h2c).
// Usage: node http2_node_push_server.js <port> <readyfile>
const http2 = require('http2');
const fs = require('fs');
const port = parseInt(process.argv[2], 10);
const ready = process.argv[3];
let sessions = 0;
const server = http2.createServer();
server.on('session', () => { sessions++; });
server.on('stream', (stream, headers) => {
  if (headers[':method'] === 'CONNECT') {
    stream.respond({ ':status': 200, 'x-tunnel': 'node' });
    stream.on('data', d => stream.write('echo:' + d.toString()));
    stream.on('end', () => stream.end());
    return;
  }
  if (headers[':path'] === '/push') {
    stream.pushStream({ ':path': '/pushed' }, (err, ps) => {
      if (err) return;
      ps.on('error', () => {});
      ps.respond({ ':status': 200, 'content-type': 'text/plain' });
      ps.end('node-pushed');
    });
    stream.respond({ ':status': 200, 'content-type': 'text/plain' });
    stream.end('node-main');
    return;
  }
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('ok');
});
server.listen(port, '127.0.0.1', () => fs.writeFileSync(ready, String(port)));
setTimeout(() => process.exit(0), 30000);
