// Node.js cleartext HTTP/2 test server (h2c prior knowledge) for AOT client tests.
// Usage: node http2_node_h2c_server.js <port> <ready-file>
const http2 = require('http2');
const fs = require('fs');
const port = parseInt(process.argv[2], 10);
const ready = process.argv[3];
let sessions = 0;
const server = http2.createServer();
server.on('session', () => { sessions++; console.log('SESSION', sessions); });
server.on('stream', (stream, headers) => {
  let body = '';
  stream.on('data', (c) => { body += c.toString(); });
  stream.on('end', () => {
    console.log('REQ', headers[':method'], headers[':path'], 'x=' + (headers['x-test'] || '-'), 'len=' + body.length);
    if (headers[':path'] === '/post') {
      stream.respond({ ':status': 201, 'x-echo-len': String(body.length), 'content-type': 'text/plain' });
      stream.end('echo:' + body);
    } else if (headers[':path'] === '/big') {
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('B'.repeat(100000));
    } else {
      stream.respond({ ':status': 200, 'x-h2': 'cleartext', 'content-type': 'text/plain' });
      stream.end('hello-h2c:' + headers[':path'] + ':' + (headers['x-test'] || '-'));
    }
  });
});
server.listen(port, '127.0.0.1', () => fs.writeFileSync(ready, String(port)));
setTimeout(() => process.exit(0), 60000);
