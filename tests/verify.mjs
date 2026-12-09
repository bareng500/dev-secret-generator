// Üreticilerin doğrulama testi.
// Çalıştırma: node tests/verify.mjs
// openssl ve ssh-keygen PATH'te varsa PEM ve OpenSSH anahtarlarını bu araçlarla da doğrular.
import { readFileSync, writeFileSync, mkdtempSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
vm.runInThisContext(readFileSync(join(here, '..', 'generators.js'), 'utf8'), { filename: 'generators.js' });
const { SecretGen } = globalThis;
const { CATEGORIES, internals } = SecretGen;

let failures = 0;
let checks = 0;
const fail = (id, msg) => {
  failures++;
  console.error(`✗ ${id}: ${msg}`);
};
const ok = (cond, id, msg) => {
  checks++;
  if (!cond) fail(id, msg);
};

const tmp = mkdtempSync(join(tmpdir(), 'secretgen-'));
const has = (cmd) => spawnSync(cmd, ['-h'], { encoding: 'utf8' }).error === undefined;
const HAS_OPENSSL = has('openssl');
const HAS_SSHKEYGEN = has('ssh-keygen');

function normalize(result) {
  if (typeof result === 'string') return { parts: [{ label: null, value: result }], copy: result };
  return { parts: result.parts, copy: result.copy ?? result.parts.map((p) => p.value).join('\n\n') };
}

function decodeLength(value, decode) {
  if (decode === 'hex') return value.length / 2;
  if (decode === 'base64') return Buffer.from(value, 'base64').length;
  if (decode === 'base64url') return Buffer.from(value, 'base64url').length;
  throw new Error(decode);
}

function run(cmd, args, input) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', input });
  // Windows araçları CRLF basabilir.
  return { ...r, stdout: (r.stdout || '').replace(/\r/g, ''), stderr: (r.stderr || '').replace(/\r/g, '') };
}

const items = SecretGen.allItems();
const ids = new Set();
for (const c of CATEGORIES) {
  ok(c.name && c.need && c.rows.length > 0, c.id, 'kategori adı / ihtiyaç açıklaması eksik');
}
for (const it of items) {
  ok(!ids.has(it.id), it.id, 'kimlik tekrar ediyor');
  ids.add(it.id);
  ok(it.title.length > 15, it.id, 'popup başlığı çok kısa');
  ok(it.short && it.short.length <= 22, it.id, `buton adı boş veya uzun: ${it.short}`);
  ok(typeof it.re === 'string' && it.re.length > 3, it.id, 'regex eksik');
}

const now = Date.now();

for (const it of items) {
  const first = it.gen();
  const isAsync = first && typeof first.then === 'function';
  const iterations = isAsync ? 1 : 40;
  const seen = new Set();

  for (let i = 0; i < iterations; i++) {
    const raw = i === 0 ? await first : await it.gen();
    const { parts, copy } = normalize(raw);
    ok(copy && copy.length > 0, it.id, 'boş çıktı');
    // ("NaN" aranmaz: rastgele Base64 içinde tesadüfen geçebilir; biçimi zaten regex doğruluyor.)
    ok(!/undefined|\[object /.test(copy), it.id, `şüpheli çıktı: ${copy.slice(0, 80)}`);
    for (const p of parts) ok(typeof p.value === 'string' && p.value.length > 0, it.id, 'boş parça');
    seen.add(copy);

    // Butonda gösterilen regex, panoya giden metnin TAMAMIYLA eşleşmeli.
    ok(new RegExp(`^(?:${it.re})$`).test(copy), it.id, `regex uyuşmadı: /${it.re}/ ← ${JSON.stringify(copy.slice(0, 120))}`);

    const e = it.expect;
    if (!e || parts.length !== 1) continue;
    const v = parts[0].value;
    if (e.requiredSets) {
      for (const set of e.requiredSets) {
        ok(Array.from(v).some((c) => set.includes(c)), it.id, `zorunlu küme eksik (${set.slice(0, 10)}…): ${v}`);
      }
    }
    if (e.bytes) ok(decodeLength(v, e.decode) === e.bytes, it.id, `çözülen bayt sayısı ≠ ${e.bytes}`);
  }
  // Küçük değer uzaylarında (4-6 haneli PIN/OTP) tekrar doğaldır.
  const smallSpace = /^(pw-pin-4|pw-pin-6|otp6)$/.test(it.id);
  if (!isAsync && !smallSpace) ok(seen.size === iterations, it.id, `tekrar eden değer üretildi (${seen.size}/${iterations})`);

  /* --- Türe özel derin kontroller --- */
  const kind = it.expect && it.expect.kind;
  if (kind && kind.startsWith('pem')) {
    const { parts } = normalize(await first);
    const [priv, pub] = parts.map((p) => p.value);
    ok(priv.startsWith('-----BEGIN PRIVATE KEY-----') && pub.startsWith('-----BEGIN PUBLIC KEY-----'), it.id, 'PEM başlığı hatalı');
    // Node ile: private'dan türetilen public, verilen public ile aynı mı?
    const derived = createPublicKey(createPrivateKey(priv)).export({ type: 'spki', format: 'pem' }).trim();
    ok(derived === pub.trim(), it.id, 'Node: public key private key ile eşleşmiyor');
    if (HAS_OPENSSL) {
      const f = join(tmp, `${it.id}.pem`);
      writeFileSync(f, priv + '\n');
      const r = run('openssl', ['pkey', '-in', f, '-pubout']);
      ok(r.status === 0 && r.stdout.trim() === pub.trim(), it.id, `openssl pkey -pubout uyuşmadı: ${r.stderr}`);
      if (kind === 'pem-rsa' || kind === 'pem-ec') {
        const c = run('openssl', ['pkey', '-in', f, '-check', '-noout']);
        ok(c.status === 0, it.id, `openssl -check başarısız: ${c.stderr}`);
      }
    }
  }

  if (kind === 'jwk') {
    const { parts } = normalize(await first);
    const priv = JSON.parse(parts[0].value);
    const jwks = JSON.parse(parts[1].value);
    ok(jwks.keys.length === 1 && jwks.keys[0].kid === priv.kid, it.id, 'kid uyuşmuyor');
    ok(!('d' in jwks.keys[0]), it.id, 'public JWKS içinde private alan var!');
    ok(!('key_ops' in priv) && !('ext' in priv), it.id, 'temizlenmemiş JWK alanları');
    const { kid, use, alg, ...privJwk } = priv;
    const { kid: k2, use: u2, alg: a2, ...pubJwk } = jwks.keys[0];
    const derived = createPublicKey(createPrivateKey({ key: privJwk, format: 'jwk' })).export({ format: 'jwk' });
    ok(JSON.stringify(derived) === JSON.stringify(createPublicKey({ key: pubJwk, format: 'jwk' }).export({ format: 'jwk' })), it.id, 'JWK çifti eşleşmiyor');
  }

  if (kind === 'ssh') {
    const { parts } = normalize(await first);
    const [priv, pub] = parts.map((p) => p.value);
    ok(priv.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----'), it.id, 'OpenSSH başlığı hatalı');
    if (HAS_SSHKEYGEN) {
      const f = join(tmp, it.id);
      writeFileSync(f, priv + '\n', { mode: 0o600 });
      try { chmodSync(f, 0o600); } catch (_) { /* Windows */ }
      const r = run('ssh-keygen', ['-y', '-f', f]);
      const got = r.stdout.trim().split(' ').slice(0, 2).join(' ');
      ok(r.status === 0 && got === pub.trim(), it.id, `ssh-keygen -y uyuşmadı (status ${r.status}): ${r.stderr.trim()}`);
      writeFileSync(f + '.pub', pub + '\n');
      const l = run('ssh-keygen', ['-l', '-f', f + '.pub']);
      ok(l.status === 0, it.id, `ssh-keygen -l başarısız: ${l.stderr}`);
      if (l.status === 0) console.log(`  ${it.id}: ${l.stdout.trim()}`);
    }
  }
}

/* --- Özel biçim kontrolleri --- */

{
  const r = normalize(await items.find((i) => i.id === 'pkce').gen());
  const verifier = r.parts[0].value;
  const challenge = r.parts[1].value;
  ok(verifier.length === 43, 'pkce', 'verifier uzunluğu');
  ok(createHash('sha256').update(verifier).digest('base64url') === challenge, 'pkce', 'challenge yanlış');
}
{
  const v7 = items.find((i) => i.id === 'uuid-v7').gen();
  const ms = parseInt(v7.replace(/-/g, '').slice(0, 12), 16);
  ok(Math.abs(ms - now) < 60000, 'uuid-v7', 'zaman damgası hatalı');
}
{
  const u = items.find((i) => i.id === 'ulid').gen();
  let ms = 0;
  for (const c of u.slice(0, 10)) ms = ms * 32 + internals.CROCKFORD32.indexOf(c);
  ok(Math.abs(ms - now) < 60000, 'ulid', 'zaman damgası hatalı');
}
{
  const k = items.find((i) => i.id === 'ksuid').gen();
  let n = 0n;
  for (const c of k) n = n * 62n + BigInt(internals.BASE62.indexOf(c));
  const secs = Number(n >> 128n) + internals.KSUID_EPOCH;
  ok(Math.abs(secs * 1000 - now) < 60000, 'ksuid', 'zaman damgası hatalı');
}
{
  const o = items.find((i) => i.id === 'objectid').gen();
  ok(Math.abs(parseInt(o.slice(0, 8), 16) * 1000 - now) < 60000, 'objectid', 'zaman damgası hatalı');
}
{
  const s = BigInt(items.find((i) => i.id === 'snowflake').gen());
  const ms = Number((s >> 22n) + internals.TWITTER_EPOCH);
  ok(Math.abs(ms - now) < 60000, 'snowflake', 'zaman damgası hatalı');
}
{
  const wp = items.find((i) => i.id === 'wordpress').gen().split('\n');
  ok(wp.length === 8, 'wordpress', 'satır sayısı');
  for (const line of wp) ok(/^define\( '[A-Z_]+',\s+'[^'\\]{64}' \);$/.test(line), 'wordpress', `satır biçimi: ${line}`);
}
{
  const mk = items.find((i) => i.id === 'aspnet-machinekey').gen();
  ok(/validationKey="[0-9A-F]{128}"/.test(mk) && /decryptionKey="[0-9A-F]{64}"/.test(mk), 'aspnet-machinekey', 'biçim');
}
{
  const r = normalize(items.find((i) => i.id === 'basic-auth').gen());
  const [user, pass, header] = r.parts.map((p) => p.value);
  ok(Buffer.from(header.split(' ').pop(), 'base64').toString() === `${user}:${pass}`, 'basic-auth', 'başlık yanlış');
}
{
  const r = normalize(items.find((i) => i.id === 'k8s-secret').gen());
  const b64 = r.parts[0].value.match(/password: (\S+)/)[1];
  ok(Buffer.from(b64, 'base64').toString() === r.parts[1].value, 'k8s-secret', 'base64 değeri ham değerle eşleşmiyor');
}
{
  const r = normalize(items.find((i) => i.id === 'totp-uri').gen());
  ok(/^otpauth:\/\/totp\/.+\?secret=[A-Z2-7]{32}&issuer=/.test(r.copy), 'totp-uri', 'URI biçimi');
}
{
  const codes = items.find((i) => i.id === 'recovery').gen().split('\n');
  ok(codes.length === 10 && codes.every((c) => /^[a-z2-9]{5}-[a-z2-9]{5}$/.test(c)), 'recovery', 'biçim');
}
{
  // Base32 kodlayıcı RFC 4648 test vektörleri
  const t = (s) => internals.toBase32(new TextEncoder().encode(s));
  ok(t('f') === 'MY' && t('fo') === 'MZXQ' && t('foobar') === 'MZXW6YTBOI', 'base32', 'RFC 4648 vektörleri');
}
{
  // randomInt düzgün dağılım (kaba ki-kare kontrolü)
  const N = 200000;
  const buckets = new Array(10).fill(0);
  for (let i = 0; i < N; i++) buckets[internals.randomInt(10)]++;
  const chi = buckets.reduce((s, b) => s + (b - N / 10) ** 2 / (N / 10), 0);
  ok(chi < 30, 'randomInt', `dağılım şüpheli (χ²=${chi.toFixed(1)})`);
}
{
  const set = new Set(Array.from({ length: 5000 }, () => items.find((i) => i.id === 'uuid-v4').gen()));
  ok(set.size === 5000, 'uuid-v4', 'çakışma');
}

rmSync(tmp, { recursive: true, force: true });

const total = items.length;
console.log(`\n${total} buton · ${checks} kontrol · openssl: ${HAS_OPENSSL ? 'evet' : 'yok'} · ssh-keygen: ${HAS_SSHKEYGEN ? 'evet' : 'yok'}`);
if (failures) {
  console.error(`${failures} hata`);
  process.exit(1);
}
console.log('Tüm kontroller geçti ✓');
