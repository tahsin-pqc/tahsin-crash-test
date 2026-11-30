// args: host port cafile groups("" = default)
const tls = require('tls'), fs = require('fs');
const [host, port, ca, groups] = process.argv.slice(2);
const opts = { host, port: +port, servername: 'localhost', ca: fs.readFileSync(ca), minVersion: 'TLSv1.3' };
if (groups) opts.ecdhCurve = groups.split(',').join(':');
const out = (o) => console.log(JSON.stringify({ runtime: 'node ' + process.version + ' openssl ' + process.versions.openssl, ...o }));
try {
  const s = tls.connect(opts, () => { const e = s.getEphemeralKeyInfo(); out({ ok: true, version: s.getProtocol(), cipher: s.getCipher().name, group: e.name || e.type, authorized: s.authorized }); s.end(); });
  s.on('error', (e) => out({ ok: false, error: e.message }));
} catch (e) { out({ ok: false, error: e.message }); }
