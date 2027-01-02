// Node.js HTTP/2 TLS test server for AOT HTTP/2 client interoperability.
// Usage: node http2_node_server.js <certdir> <port> <ready-file>
const http2 = require('http2');
const fs = require('fs');
const dir = process.argv[2];
const port = parseInt(process.argv[3], 10);
const ready = process.argv[4];
const server = http2.createSecureServer({
  key: fs.readFileSync(dir + '/leaf.key'),
  cert: fs.readFileSync(dir + '/server_chain.pem'),
  allowHTTP1: false,
  maxHeaderListSize: 100000,
});
let sessions = 0;
server.on('session', () => { sessions++; console.log('SESSION', sessions); });
server.on('stream', (stream, headers) => {
  let body = '';
  stream.on('data', (c) => { body += c.toString(); });
  stream.on('end', () => {
    console.log('REQ', headers[':method'], headers[':path'], 'len=' + body.length,
      'xbig=' + (headers['x-big'] ? headers['x-big'].length : 0));
    if (headers[':path'] === '/big') {
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('B'.repeat(200000));
    } else if (headers[':path'] === '/post') {
      stream.respond({ ':status': 201, 'x-echo-len': String(body.length) });
      stream.end('echo:' + body);
    } else {
      stream.respond({ ':status': 200, 'content-type': 'text/plain', 'x-h2': 'yes' });
      stream.end('hello-h2:' + headers[':path'] + ':' + headers['x-test']);
    }
  });
});
server.listen(port, '127.0.0.1', () => fs.writeFileSync(ready, String(port)));
setTimeout(() => process.exit(0), 60000);
