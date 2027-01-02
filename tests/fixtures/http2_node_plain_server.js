// Node.js plain HTTP/1.1 server used to check h2c Upgrade fallback.
// Usage: node http2_node_plain_server.js <port> <ready-file>
const http = require('http');
const fs = require('fs');
const port = parseInt(process.argv[2], 10);
const ready = process.argv[3];
const server = http.createServer((req, res) => {
  console.log('H1', req.method, req.url);
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('plain-http1');
});
server.listen(port, '127.0.0.1', () => fs.writeFileSync(ready, String(port)));
setTimeout(() => process.exit(0), 60000);
