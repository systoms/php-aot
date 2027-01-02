// Raw HTTP/1.1 Upgrade: h2c client check against the AOT HttpServer.
// Sends Upgrade: h2c + HTTP2-Settings, expects 101, then reads the HTTP/2
// response on stream 1 and checks the DATA payload.
// Usage: node http2_node_upgrade.js <port>
const net = require('net');
const port = parseInt(process.argv[2], 10);
const settings = Buffer.from([0, 2, 0, 0, 0, 0]).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sock = net.connect(port, '127.0.0.1', () => {
  sock.write('GET /hello HTTP/1.1\r\nHost: 127.0.0.1:' + port + '\r\n' +
    'Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: ' + settings + '\r\n\r\n');
});
let buf = Buffer.alloc(0);
let upgraded = false;
let body = '';
let done = false;
function finish(ok, msg) {
  if (done) return;
  done = true;
  console.log((ok ? 'UPGRADE OK ' : 'UPGRADE FAIL ') + msg);
  sock.destroy();
  setTimeout(() => process.exit(ok ? 0 : 1), 100);
}
sock.on('data', (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  if (!upgraded) {
    const idx = buf.indexOf('\r\n\r\n');
    if (idx < 0) return;
    const head = buf.slice(0, idx).toString();
    if (!head.startsWith('HTTP/1.1 101')) return finish(false, head.split('\r\n')[0]);
    upgraded = true;
    buf = buf.slice(idx + 4);
    sock.write(Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'));
    sock.write(Buffer.from([0, 0, 0, 4, 0, 0, 0, 0, 0]));
  }
  while (buf.length >= 9) {
    const len = (buf[0] << 16) | (buf[1] << 8) | buf[2];
    if (buf.length < 9 + len) break;
    const type = buf[3];
    const flags = buf[4];
    const sid = buf.readUInt32BE(5) & 0x7fffffff;
    const payload = buf.slice(9, 9 + len);
    buf = buf.slice(9 + len);
    if (type === 0 && sid === 1) body += payload.toString();
    if (sid === 1 && ((type === 0 && (flags & 1)) || (type === 1 && (flags & 1)))) {
      if (body.indexOf('hello:/hello') >= 0) return finish(true, body);
      return finish(false, 'stream1 end without expected body: ' + body);
    }
  }
});
sock.on('error', (e) => finish(false, e.message));
setTimeout(() => finish(false, 'timeout body=' + body), 8000);
