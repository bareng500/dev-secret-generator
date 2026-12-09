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

/* --- İki dillilik: her görünen metin ya dilden bağımsız string ya da { en, tr } --- */
const LANGS = ['en', 'tr'];
const textIn = (v, lang) => (typeof v === 'string' ? v : v && v[lang]);
const bilingual = (v) => typeof v === 'string' || (v && LANGS.every((l) => typeof v[l] === 'string' && v[l].length > 0));

// Ulusal kimlik numaraları gerçek veri olmasa da çıktıya yazılmaz (KVKK politikası).
const show = (it, text) => (it.id.startsWith('nid-') ? '[maskelendi]' : JSON.stringify(String(text).slice(0, 120)));

const items = SecretGen.allItems();
const ids = new Set();
for (const c of CATEGORIES) {
  ok(bilingual(c.name) && bilingual(c.need) && c.rows.length > 0, c.id, 'kategori adı / ihtiyaç açıklaması eksik veya tek dilli');
  for (const r of c.rows) if (r.label !== undefined) ok(bilingual(r.label), c.id, 'satır etiketi tek dilli');
}
for (const it of items) {
  ok(!ids.has(it.id), it.id, 'kimlik tekrar ediyor');
  ids.add(it.id);
  ok(typeof it.title === 'object' && bilingual(it.title), it.id, 'popup başlığı iki dilli değil');
  for (const l of LANGS) {
    ok(textIn(it.title, l).length > 15, it.id, `popup başlığı çok kısa (${l})`);
    ok(bilingual(it.short) && textIn(it.short, l).length <= 22, it.id, `buton adı boş / uzun (${l})`);
  }
  ok(typeof it.re === 'string' && it.re.length > 3, it.id, 'regex eksik');
}

/* --- Ulusal kimlik numaraları: üreticiden bağımsız yazılmış doğrulayıcılar --- */
const digits = (s) => Array.from(s.replace(/\D/g, ''), Number);
const CF_ODD_MAP = { 0: 1, 1: 0, 2: 5, 3: 7, 4: 9, 5: 13, 6: 15, 7: 17, 8: 19, 9: 21, A: 1, B: 0, C: 5, D: 7, E: 9, F: 13, G: 15, H: 17, I: 19, J: 21, K: 2, L: 4, M: 18, N: 20, O: 11, P: 3, Q: 6, R: 8, S: 12, T: 14, U: 16, V: 10, W: 22, X: 25, Y: 24, Z: 23 };
const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]; // prettier-ignore
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]; // prettier-ignore
const luhnValid = (d) => d.slice().reverse().reduce((s, x, i) => s + (i % 2 ? (x * 2 > 9 ? x * 2 - 9 : x * 2) : x), 0) % 10 === 0;

const NATIONAL = {
  'nid-tr': (v) => {
    const d = digits(v);
    if (d.length !== 11 || d[0] === 0) return false;
    const d10 = (((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10 + 10) % 10;
    return d10 === d[9] && d.slice(0, 10).reduce((a, b) => a + b, 0) % 10 === d[10];
  },
  'nid-us': (v) => {
    const [a, g, s] = v.split('-').map(Number);
    return a > 0 && a !== 666 && a < 900 && g > 0 && s > 0;
  },
  'nid-uk': (v) => {
    const p = v.slice(0, 2);
    return !['BG', 'GB', 'KN', 'NK', 'NT', 'TN', 'ZZ'].includes(p) && !/[DFIQUV]/.test(p) && p[1] !== 'O';
  },
  'nid-de': (v) => {
    const d = digits(v);
    if (d.length !== 11 || d[0] === 0) return false;
    const counts = new Array(10).fill(0);
    d.slice(0, 10).forEach((x) => counts[x]++);
    const multi = counts.filter((c) => c > 1);
    if (multi.length !== 1 || multi[0] > 3 || /(\d)\1\1/.test(v.slice(0, 10))) return false;
    // ISO 7064 MOD 11,10 doğrulama biçimi: son hane işlendiğinde ara toplam 1 olmalı.
    let p = 10;
    for (let i = 0; i < 10; i++) {
      const s = (d[i] + p) % 10 || 10;
      p = (2 * s) % 11;
    }
    return (p + d[10]) % 10 === 1;
  },
  'nid-fr': (v) => {
    const s = v.replace(/ /g, '');
    const month = Number(s.slice(3, 5));
    return month >= 1 && month <= 12 && s.slice(5, 7) !== '20' && (BigInt(s.slice(0, 13)) + BigInt(s.slice(13))) % 97n === 0n;
  },
  'nid-es': (v) => 'TRWAGMYFPDXBNJZSQVHLCKE'.charAt(Number(v.slice(0, 8)) % 23) === v[8],
  'nid-it': (v) => {
    let sum = 0;
    for (let i = 0; i < 15; i++) sum += i % 2 === 0 ? CF_ODD_MAP[v[i]] : /\d/.test(v[i]) ? Number(v[i]) : v.charCodeAt(i) - 65;
    const day = Number(v.slice(9, 11));
    return (day >= 1 && day <= 31) || (day >= 41 && day <= 71) ? String.fromCharCode(65 + (sum % 26)) === v[15] : false;
  },
  'nid-nl': (v) => {
    const d = digits(v);
    return (d.slice(0, 8).reduce((a, x, i) => a + x * (9 - i), 0) - d[8]) % 11 === 0;
  },
  'nid-pl': (v) => {
    const d = digits(v);
    const w = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3, 1];
    const month = Number(v.slice(2, 4)) % 20;
    return month >= 1 && month <= 12 && d.reduce((a, x, i) => a + x * w[i], 0) % 10 === 0;
  },
  'nid-br': (v) => {
    const d = digits(v);
    const check = (n) => {
      const r = 11 - (d.slice(0, n).reduce((a, x, i) => a + x * (n + 1 - i), 0) % 11);
      return r >= 10 ? 0 : r;
    };
    return check(9) === d[9] && check(10) === d[10];
  },
  'nid-cn': (v) => {
    // ISO 7064 MOD 11-2: Σ a_i · 2^(17−i) ≡ 1 (mod 11), X = 10
    const vals = Array.from(v, (c) => (c === 'X' ? 10 : Number(c)));
    return vals.reduce((a, x, i) => a + x * (2 ** (17 - i) % 11), 0) % 11 === 1;
  },
  'nid-in': (v) => {
    let c = 0;
    digits(v).reverse().forEach((x, i) => {
      c = VD[c][VP[i % 8][x]];
    });
    return c === 0;
  },
  'nid-ca': (v) => luhnValid(digits(v)),
};
const NATIONAL_HAS_CHECKSUM = new Set(Object.keys(NATIONAL).filter((k) => k !== 'nid-us' && k !== 'nid-uk'));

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
    ok(!/undefined|\[object /.test(copy), it.id, `şüpheli çıktı: ${show(it, copy)}`);
    for (const p of parts) {
      ok(typeof p.value === 'string' && p.value.length > 0, it.id, 'boş parça');
      if (p.label !== null && p.label !== undefined) ok(bilingual(p.label), it.id, 'parça etiketi tek dilli');
    }
    seen.add(copy);

    // Butonda gösterilen regex, panoya giden metnin TAMAMIYLA eşleşmeli.
    ok(new RegExp(`^(?:${it.re})$`).test(copy), it.id, `regex uyuşmadı: /${it.re}/ ← ${show(it, copy)}`);

    const e = it.expect;
    if (!e || parts.length !== 1) continue;
    const v = parts[0].value;
    if (e.national) {
      ok(NATIONAL[e.national](v), it.id, 'kimlik numarası doğrulamadan geçmedi');
      if (NATIONAL_HAS_CHECKSUM.has(e.national)) {
        // Mutasyon: kontrol hanesi/harfi değiştirilince doğrulama başarısız olmalı.
        const last = v[v.length - 1];
        const pool = /\d/.test(last) ? '0123456789' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        const alt = pool[(pool.indexOf(last) + 1 + internals.randomInt(pool.length - 1)) % pool.length];
        ok(!NATIONAL[e.national](v.slice(0, -1) + alt), it.id, 'bozuk kontrol hanesi fark edilmedi');
      }
    }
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
