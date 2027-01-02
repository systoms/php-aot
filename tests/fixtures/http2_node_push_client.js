// Node HTTP/2 client: verifies server push + CONNECT tunnel against the AOT server.
// Usage: node http2_node_push_client.js <port>
const http2 = require('http2');
const port = parseInt(process.argv[2], 10);
const client = http2.connect('http://127.0.0.1:' + port);
const pushes = {};
client.on('stream', (ps, headers) => {
  let data = '';
  // Note: Node does not emit a 'response' event for pushed streams,
  // so the promised path and payload are what we verify here.
  ps.on('data', c => { data += c; });
  ps.on('end', () => { pushes[headers[':path']] = data; });
});
const r = client.request({ ':method': 'GET', ':path': '/push' });
let body = '';
r.on('data', c => { body += c; });
r.on('end', () => {
  setTimeout(() => {
    console.log('main=' + body + ';push=' + JSON.stringify(pushes));
    const c2 = client.request({ ':method': 'CONNECT', ':authority': 'example.com:443' });
    let cbody = '';
    c2.on('response', h => console.log('cstatus=' + h[':status'] + ':xt=' + (h['x-tunnel'] || '-')));
    c2.on('data', d => {
      cbody += d;
      if (cbody === 'tun:ping') c2.write('quit');
    });
    c2.on('end', () => {
      console.log('chtml=' + cbody);
      client.close();
      setTimeout(() => process.exit(0), 200);
    });
    c2.write('ping');
  }, 200);
});
setTimeout(() => { console.log('TIMEOUT'); process.exit(1); }, 10000);
