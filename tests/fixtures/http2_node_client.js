// Node.js HTTP/2 client against the native AOT h2c server (prior knowledge).
// Usage: node http2_node_client.js <port>
const http2 = require('http2');
const port = parseInt(process.argv[2], 10);
const client = http2.connect('http://127.0.0.1:' + port);
function req(path, method, body, headers) {
  return new Promise((resolve, reject) => {
    const r = client.request(Object.assign({ ':method': method, ':path': path }, headers || {}));
    let hdrs = {};
    r.on('response', (h) => { hdrs = h; });
    let data = '';
    r.setEncoding('utf8');
    r.on('data', (c) => { data += c; });
    r.on('end', () => resolve({ status: hdrs[':status'], headers: hdrs, body: data }));
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}
(async () => {
  let err = '';
  client.on('error', (e) => { err = e.message; });
  const r1 = await req('/hello', 'GET');
  console.log('r1=' + r1.status + ':' + r1.headers['x-test'] + ':' + r1.body);
  const r2 = await req('/echo', 'POST', 'abc123', { 'x-custom': 'v' });
  console.log('r2=' + r2.status + ':' + r2.headers['x-test'] + ':' + r2.body);
  const bigBody = 'Z'.repeat(120000);
  const r3 = await req('/post', 'POST', bigBody);
  console.log('r3=' + r3.status + ':' + r3.headers['x-echo-len'] + ':' + r3.body.length);
  const r4 = await req('/big', 'GET');
  console.log('r4=' + r4.status + ':' + r4.body.length + ':' + r4.body.charAt(0));
  const list = await Promise.all([req('/c1', 'GET'), req('/c2', 'GET'), req('/c3', 'GET')]);
  console.log('r5=' + list.map((x) => x.status + x.body).join(','));
  client.close();
  setTimeout(() => process.exit(err === '' ? 0 : 1), 200);
})().catch((e) => { console.log('FAIL ' + e.message); process.exit(1); });
