/*
 * generators.js — Tüm şifre, token ve anahtar üreticileri.
 *
 * - Rastgelelik yalnızca Web Crypto API'den gelir (crypto.getRandomValues / crypto.subtle).
 *   Math.random hiçbir yerde kullanılmaz.
 * - Karakter seçimi reddetme örneklemesi (rejection sampling) ile yapılır; modulo sapması yoktur.
 * - DOM'a dokunmaz: hem tarayıcıda hem Node.js'te (testler için) çalışır.
 * - Hiçbir değer ağ üzerinden gönderilmez veya saklanmaz.
 */
(function (root) {
  'use strict';

  const webcrypto = root.crypto;
  const enc = new TextEncoder();

  /** İki dilli metin: { en, tr }. Varsayılan dil İngilizce. */
  const L = (en, tr) => ({ en, tr });

  /* ------------------------------------------------------------------ */
  /* Rastgelelik çekirdeği                                               */
  /* ------------------------------------------------------------------ */

  function randomBytes(n) {
    const out = new Uint8Array(n);
    // getRandomValues tek çağrıda en fazla 65536 bayt doldurur.
    for (let i = 0; i < n; i += 65536) {
      webcrypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
    }
    return out;
  }

  const U32 = 0x100000000;

  /** [0, max) aralığında, sapmasız (uniform) rastgele tam sayı. */
  function randomInt(max) {
    if (!Number.isInteger(max) || max < 1 || max > U32) {
      throw new RangeError('randomInt: geçersiz üst sınır');
    }
    const limit = U32 - (U32 % max);
    const buf = new Uint32Array(1);
    for (;;) {
      webcrypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % max;
    }
  }

  function randomString(alphabet, length) {
    const chars = Array.from(alphabet);
    let out = '';
    for (let i = 0; i < length; i++) out += chars[randomInt(chars.length)];
    return out;
  }

  function hasAny(str, set) {
    for (const ch of str) if (set.includes(ch)) return true;
    return false;
  }

  /**
   * Her karakter kümesinden en az bir karakter içeren şifre.
   * Koşulu sağlamayan adaylar atılıp yeniden üretilir; böylece dağılım geçerli
   * şifreler arasında düzgün kalır.
   */
  function password(length, sets) {
    const pool = sets.join('');
    for (let attempt = 0; attempt < 100000; attempt++) {
      const pw = randomString(pool, length);
      if (sets.every((set) => hasAny(pw, set))) return pw;
    }
    throw new Error('Şifre üretilemedi');
  }

  /* ------------------------------------------------------------------ */
  /* Kodlayıcılar                                                        */
  /* ------------------------------------------------------------------ */

  function toHex(bytes) {
    let s = '';
    for (const b of bytes) s += b.toString(16).padStart(2, '0');
    return s;
  }

  function toBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  function toBase64UrlPadded(bytes) {
    return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_');
  }

  function toBase64Url(bytes) {
    return toBase64UrlPadded(bytes).replace(/=+$/, '');
  }

  function fromBase64Url(s) {
    let b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const bin = atob(b64);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  const B32_RFC4648 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  function toBase32(bytes, alphabet = B32_RFC4648) {
    let bits = 0;
    let value = 0;
    let out = '';
    for (const b of bytes) {
      value = ((value << 8) | b) & 0xffff;
      bits += 8;
      while (bits >= 5) {
        out += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
    return out;
  }

  function bytesToBigInt(bytes) {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    return n;
  }

  function bigIntToBase(n, alphabet, minLength) {
    const base = BigInt(alphabet.length);
    let s = '';
    while (n > 0n) {
      s = alphabet[Number(n % base)] + s;
      n /= base;
    }
    return s.padStart(minLength, alphabet[0]);
  }

  function concatBytes(...arrays) {
    const total = arrays.reduce((sum, a) => sum + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function wrap(str, width) {
    return str.match(new RegExp(`.{1,${width}}`, 'g')).join('\n');
  }

  function pem(label, der) {
    return `-----BEGIN ${label}-----\n${wrap(toBase64(new Uint8Array(der)), 64)}\n-----END ${label}-----`;
  }

  /* ------------------------------------------------------------------ */
  /* Karakter kümeleri                                                   */
  /* ------------------------------------------------------------------ */

  const DIGITS = '0123456789';
  const LOWER = 'abcdefghijklmnopqrstuvwxyz';
  const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const SYM_BASIC = '!@#$%^&*-_=+';
  const SYM_ALL = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
  const URL_UNRESERVED_SYM = '-._~';
  const LOWER_CLEAR = 'abcdefghijkmnopqrstuvwxyz'; // l yok
  const UPPER_CLEAR = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // I ve O yok
  const DIGITS_CLEAR = '23456789'; // 0 ve 1 yok
  const BASE62 = DIGITS + UPPER + LOWER;
  const NANOID = UPPER + LOWER + DIGITS + '_-';
  const CROCKFORD32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const CODE_CLEAR = UPPER_CLEAR + DIGITS_CLEAR;
  const RECOVERY = 'abcdefghjkmnpqrstuvwxyz23456789';
  const DJANGO = 'abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)';
  // wp_generate_password(64, true, true) alfabesi; ' ve \ PHP dizesini bozmasın diye zaten yok.
  const WORDPRESS = LOWER + UPPER + DIGITS + '!@#$%^&*()-_ []{}<>~`+=,.;:/?|';

  /* ------------------------------------------------------------------ */
  /* Kimlik (ID) biçimleri                                               */
  /* ------------------------------------------------------------------ */

  function formatUuid(b) {
    const h = toHex(b);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function uuidV4() {
    const b = randomBytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    return formatUuid(b);
  }

  function uuidV7() {
    const b = randomBytes(16);
    let t = Date.now();
    for (let i = 5; i >= 0; i--) {
      b[i] = t % 256;
      t = Math.floor(t / 256);
    }
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    return formatUuid(b);
  }

  function ulid() {
    let t = Date.now();
    let time = '';
    for (let i = 0; i < 10; i++) {
      time = CROCKFORD32[t % 32] + time;
      t = Math.floor(t / 32);
    }
    return time + randomString(CROCKFORD32, 16);
  }

  const KSUID_EPOCH = 1400000000;

  function ksuid() {
    const b = new Uint8Array(20);
    new DataView(b.buffer).setUint32(0, Math.floor(Date.now() / 1000) - KSUID_EPOCH);
    b.set(randomBytes(16), 4);
    return bigIntToBase(bytesToBigInt(b), BASE62, 27);
  }

  function objectId() {
    const b = randomBytes(12);
    new DataView(b.buffer).setUint32(0, Math.floor(Date.now() / 1000));
    return toHex(b);
  }

  const TWITTER_EPOCH = 1288834974657n;

  function snowflake() {
    const ms = BigInt(Date.now()) - TWITTER_EPOCH;
    return ((ms << 22n) | (BigInt(randomInt(1024)) << 12n) | BigInt(randomInt(4096))).toString();
  }

  /* ------------------------------------------------------------------ */
  /* SubtleCrypto tabanlı üreticiler                                     */
  /* ------------------------------------------------------------------ */

  function subtle() {
    if (!webcrypto.subtle) {
      const error = new Error('This generator needs Web Crypto SubtleCrypto. Open the page over HTTPS, localhost or as a local file.');
      error.i18n = L(error.message, 'Bu üretici Web Crypto SubtleCrypto gerektirir. Sayfayı HTTPS, localhost veya yerel dosya olarak açın.');
      throw error;
    }
    return webcrypto.subtle;
  }

  const RSA = (bits) => ({
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: bits,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  });

  async function pemKeyPair(algorithm, usages = ['sign', 'verify']) {
    const kp = await subtle().generateKey(algorithm, true, usages);
    const pkcs8 = await subtle().exportKey('pkcs8', kp.privateKey);
    const spki = await subtle().exportKey('spki', kp.publicKey);
    const privatePem = pem('PRIVATE KEY', pkcs8);
    const publicPem = pem('PUBLIC KEY', spki);
    return {
      parts: [
        { label: L('Private key (PKCS#8 PEM) — keep secret', 'Private key (PKCS#8 PEM) — gizli tutun'), value: privatePem },
        { label: L('Public key (SPKI PEM) — shareable', 'Public key (SPKI PEM) — paylaşılabilir'), value: publicPem },
      ],
      copy: `${privatePem}\n${publicPem}\n`,
    };
  }

  async function jwkKeyPair(algorithm, alg) {
    const kp = await subtle().generateKey(algorithm, true, ['sign', 'verify']);
    const kid = toBase64Url(randomBytes(12));
    const clean = (jwk) => {
      const { key_ops, ext, alg: _ignored, ...rest } = jwk; // eslint-disable-line no-unused-vars
      return { kid, use: 'sig', alg, ...rest };
    };
    const priv = clean(await subtle().exportKey('jwk', kp.privateKey));
    const pub = clean(await subtle().exportKey('jwk', kp.publicKey));
    const privText = JSON.stringify(priv, null, 2);
    const jwksText = JSON.stringify({ keys: [pub] }, null, 2);
    return {
      parts: [
        { label: L('Private JWK — keep secret', 'Private JWK — gizli tutun'), value: privText },
        { label: L('Public JWKS — can be published as /.well-known/jwks.json', 'Public JWKS — /.well-known/jwks.json olarak yayınlanabilir'), value: jwksText },
      ],
      copy: `${privText}\n\n${jwksText}\n`,
    };
  }

  /* --- OpenSSH biçimi --------------------------------------------------- */

  function u32(n) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n);
    return b;
  }

  function sshString(data) {
    const bytes = typeof data === 'string' ? enc.encode(data) : data;
    return concatBytes(u32(bytes.length), bytes);
  }

  function sshMpint(bytes) {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let b = bytes.slice(i);
    if (b[0] & 0x80) b = concatBytes(new Uint8Array([0]), b);
    return sshString(b);
  }

  /** openssh-key-v1, şifresiz (cipher "none"). */
  function opensshPrivateKey(publicBlob, privateFields) {
    const check = randomBytes(4);
    let section = concatBytes(check, check, privateFields, sshString(''));
    const padLength = (8 - (section.length % 8)) % 8;
    const padding = Uint8Array.from({ length: padLength }, (_, i) => i + 1);
    section = concatBytes(section, padding);
    const blob = concatBytes(
      enc.encode('openssh-key-v1\0'),
      sshString('none'),
      sshString('none'),
      sshString(new Uint8Array(0)),
      u32(1),
      sshString(publicBlob),
      sshString(section)
    );
    return `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrap(toBase64(blob), 70)}\n-----END OPENSSH PRIVATE KEY-----`;
  }

  function sshResult(privateKey, publicLine, fileName) {
    return {
      parts: [
        { label: L(`Private key (~/.ssh/${fileName}) — keep secret`, `Private key (~/.ssh/${fileName}) — gizli tutun`), value: privateKey },
        { label: `Public key (~/.ssh/${fileName}.pub / authorized_keys)`, value: publicLine },
      ],
      copy: `${privateKey}\n\n${publicLine}\n`,
    };
  }

  async function sshEd25519() {
    const kp = await subtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const jwk = await subtle().exportKey('jwk', kp.privateKey);
    const pub = fromBase64Url(jwk.x);
    const seed = fromBase64Url(jwk.d);
    const publicBlob = concatBytes(sshString('ssh-ed25519'), sshString(pub));
    const privateFields = concatBytes(
      sshString('ssh-ed25519'),
      sshString(pub),
      sshString(concatBytes(seed, pub))
    );
    return sshResult(
      opensshPrivateKey(publicBlob, privateFields),
      `ssh-ed25519 ${toBase64(publicBlob)}`,
      'id_ed25519'
    );
  }

  async function sshRsa(bits) {
    const kp = await subtle().generateKey(RSA(bits), true, ['sign', 'verify']);
    const jwk = await subtle().exportKey('jwk', kp.privateKey);
    const [n, e, d, p, q, qi] = ['n', 'e', 'd', 'p', 'q', 'qi'].map((k) => fromBase64Url(jwk[k]));
    const publicBlob = concatBytes(sshString('ssh-rsa'), sshMpint(e), sshMpint(n));
    const privateFields = concatBytes(
      sshString('ssh-rsa'),
      sshMpint(n),
      sshMpint(e),
      sshMpint(d),
      sshMpint(qi), // iqmp = q^-1 mod p
      sshMpint(p),
      sshMpint(q)
    );
    return sshResult(
      opensshPrivateKey(publicBlob, privateFields),
      `ssh-rsa ${toBase64(publicBlob)}`,
      'id_rsa'
    );
  }

  async function pkce() {
    const verifier = toBase64Url(randomBytes(32));
    const digest = new Uint8Array(await subtle().digest('SHA-256', enc.encode(verifier)));
    const challenge = toBase64Url(digest);
    return {
      parts: [
        { label: L('code_verifier (keep on the client, send with the token request)', 'code_verifier (istemcide saklayın, token isteğinde gönderin)'), value: verifier },
        { label: L('code_challenge (send with the authorization request)', 'code_challenge (yetkilendirme isteğinde gönderin)'), value: challenge },
        { label: 'code_challenge_method', value: 'S256' },
      ],
      copy: `code_verifier=${verifier}\ncode_challenge=${challenge}\ncode_challenge_method=S256`,
    };
  }

  /* ------------------------------------------------------------------ */
  /* Bileşik çıktılar                                                    */
  /* ------------------------------------------------------------------ */

  function wordpressSalts() {
    const names = [
      'AUTH_KEY',
      'SECURE_AUTH_KEY',
      'LOGGED_IN_KEY',
      'NONCE_KEY',
      'AUTH_SALT',
      'SECURE_AUTH_SALT',
      'LOGGED_IN_SALT',
      'NONCE_SALT',
    ];
    return names
      .map((n) => `define( '${n}',${' '.repeat(18 - n.length)}'${randomString(WORDPRESS, 64)}' );`)
      .join('\n');
  }

  function aspNetMachineKey() {
    const validationKey = toHex(randomBytes(64)).toUpperCase();
    const decryptionKey = toHex(randomBytes(32)).toUpperCase();
    return (
      `<machineKey validationKey="${validationKey}"\n` +
      `            decryptionKey="${decryptionKey}"\n` +
      `            validation="HMACSHA256" decryption="AES" />`
    );
  }

  function basicAuth() {
    const user = 'user_' + randomString(LOWER + DIGITS, 8);
    const pass = password(24, [LOWER, UPPER, DIGITS]);
    const header = `Authorization: Basic ${toBase64(enc.encode(`${user}:${pass}`))}`;
    return {
      parts: [
        { label: L('Username', 'Kullanıcı adı'), value: user },
        { label: L('Password', 'Şifre'), value: pass },
        { label: L('HTTP header', 'HTTP başlığı'), value: header },
      ],
      copy: `${user}:${pass}\n${header}`,
    };
  }

  function oauthClient() {
    const clientId = uuidV4();
    const clientSecret = toBase64Url(randomBytes(32));
    return {
      parts: [
        { label: 'client_id', value: clientId },
        { label: L('client_secret — keep secret', 'client_secret — gizli tutun'), value: clientSecret },
      ],
      copy: `client_id=${clientId}\nclient_secret=${clientSecret}`,
    };
  }

  function aesCbcKeyIv() {
    const key = toHex(randomBytes(32));
    const iv = toHex(randomBytes(16));
    return {
      parts: [
        { label: L('Key (-K) — 256 bit', 'Anahtar (-K) — 256 bit'), value: key },
        { label: 'IV (-iv) — 128 bit', value: iv },
      ],
      copy: `key=${key}\niv=${iv}`,
    };
  }

  function k8sSecret() {
    const raw = randomString(BASE62, 32);
    const b64 = toBase64(enc.encode(raw));
    const manifest =
      'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\ntype: Opaque\n' +
      `data:\n  password: ${b64}`;
    return {
      parts: [
        { label: L('Secret manifest (YAML)', 'Secret manifesti (YAML)'), value: manifest },
        { label: L('Raw (decoded) value', 'Ham (decode edilmiş) değer'), value: raw },
      ],
      // Ham değer manifeste yorum olarak bile yazılmasın: panoya yalnızca manifest gider.
      copy: manifest,
    };
  }

  function totpUri() {
    const secret = toBase32(randomBytes(20));
    const uri =
      `otpauth://totp/MyApp:user%40example.com?secret=${secret}` +
      '&issuer=MyApp&algorithm=SHA1&digits=6&period=30';
    return {
      parts: [
        { label: L('otpauth URI (replace MyApp and user@example.com)', 'otpauth URI (MyApp ve user@example.com kısımlarını değiştirin)'), value: uri },
        { label: 'Secret (Base32)', value: secret },
      ],
      copy: uri,
    };
  }

  const grouped = (alphabet, groups, size, sep = '-') =>
    Array.from({ length: groups }, () => randomString(alphabet, size)).join(sep);

  /* ------------------------------------------------------------------ */
  /* Ulusal kimlik numaraları (test verisi)                              */
  /* ------------------------------------------------------------------ */
  /*
   * Hepsi rastgeledir; yalnızca biçim ve kontrol hanesi/algoritması geçerlidir.
   * Test ve form doğrulama verisi içindir.
   */

  const digitsOf = (s) => Array.from(s, Number);
  const randDigits = (n) => randomString(DIGITS, n);
  const pad = (n, width) => String(n).padStart(width, '0');

  function randomDate(fromYear, toYear) {
    return { y: fromYear + randomInt(toYear - fromYear + 1), m: 1 + randomInt(12), d: 1 + randomInt(28) };
  }

  function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }

  /** Luhn kontrol hanesi (payload'un sonuna eklenecek hane). */
  function luhnCheckDigit(payload) {
    const ds = digitsOf(payload).reverse();
    let sum = 0;
    for (let i = 0; i < ds.length; i++) {
      let x = ds[i];
      if (i % 2 === 0) {
        x *= 2;
        if (x > 9) x -= 9;
      }
      sum += x;
    }
    return (10 - (sum % 10)) % 10;
  }

  // Türkiye — T.C. Kimlik No
  function trKimlik() {
    const d = [1 + randomInt(9), ...digitsOf(randDigits(8))];
    const odd = d[0] + d[2] + d[4] + d[6] + d[8];
    const even = d[1] + d[3] + d[5] + d[7];
    d.push((((odd * 7 - even) % 10) + 10) % 10);
    d.push(d.reduce((s, x) => s + x, 0) % 10);
    return d.join('');
  }

  // ABD — SSN (kontrol hanesi yok; 000, 666 ve 9xx alanları, 00 grubu, 0000 seri numarası kullanılmaz)
  function usSsn() {
    let area;
    do area = 1 + randomInt(899);
    while (area === 666);
    return `${pad(area, 3)}-${pad(1 + randomInt(99), 2)}-${pad(1 + randomInt(9999), 4)}`;
  }

  // Birleşik Krallık — National Insurance Number
  const NINO_FIRST = 'ABCEGHJKLMNOPRSTWXYZ'; // D F I Q U V yok
  const NINO_SECOND = 'ABCEGHJKLMNPRSTWXYZ'; // ayrıca O yok
  const NINO_BANNED = ['BG', 'GB', 'KN', 'NK', 'NT', 'TN', 'ZZ'];
  function ukNino() {
    let prefix;
    do prefix = randomString(NINO_FIRST, 1) + randomString(NINO_SECOND, 1);
    while (NINO_BANNED.includes(prefix));
    const n = randDigits(6);
    return `${prefix} ${n.slice(0, 2)} ${n.slice(2, 4)} ${n.slice(4)} ${randomString('ABCD', 1)}`;
  }

  // Almanya — Steuer-IdNr: ilk 10 hanede tam bir rakam 2 veya 3 kez geçer (3 kez yan yana değil), kontrol: ISO 7064 MOD 11,10
  function deSteuerId() {
    for (;;) {
      const dup = randomInt(10);
      const count = 2 + randomInt(2);
      const others = shuffle([...Array(10).keys()].filter((x) => x !== dup)).slice(0, 10 - count);
      const d = shuffle([...others, ...Array(count).fill(dup)]);
      if (d[0] === 0 || /(\d)\1\1/.test(d.join(''))) continue;
      let product = 10;
      for (const x of d) {
        let sum = (x + product) % 10;
        if (sum === 0) sum = 10;
        product = (sum * 2) % 11;
      }
      return d.join('') + ((11 - product) % 10);
    }
  }

  // Fransa — NIR: cinsiyet, yıl, ay, departman (Korsika 20 hariç), belediye, sıra + 97 - (n mod 97)
  function frNir() {
    const sex = 1 + randomInt(2);
    const yy = pad(randomInt(100), 2);
    const mm = pad(1 + randomInt(12), 2);
    let dept;
    do dept = 1 + randomInt(95);
    while (dept === 20);
    const commune = pad(1 + randomInt(990), 3);
    const order = pad(1 + randomInt(999), 3);
    const body = `${sex}${yy}${mm}${pad(dept, 2)}${commune}${order}`;
    const key = pad(97 - Number(BigInt(body) % 97n), 2);
    return `${sex} ${yy} ${mm} ${pad(dept, 2)} ${commune} ${order} ${key}`;
  }

  // İspanya — DNI
  const DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
  function esDni() {
    const n = randDigits(8);
    return n + DNI_LETTERS[Number(n) % 23];
  }

  // İtalya — Codice Fiscale
  const CF_MONTHS = 'ABCDEHLMPRST';
  const CF_TOWNS = ['H501', 'F205', 'F839', 'L219', 'G273', 'D969', 'A944', 'D612', 'L736', 'A662'];
  const CF_ODD = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
  function itCodiceFiscale() {
    const day = 1 + randomInt(28) + (randomInt(2) ? 40 : 0);
    const body =
      randomString(UPPER, 6) + randDigits(2) + randomString(CF_MONTHS, 1) + pad(day, 2) + CF_TOWNS[randomInt(CF_TOWNS.length)];
    let sum = 0;
    for (let i = 0; i < 15; i++) {
      const ch = body[i];
      const idx = ch <= '9' ? ch.charCodeAt(0) - 48 : ch.charCodeAt(0) - 65;
      sum += i % 2 === 0 ? CF_ODD[idx] : idx;
    }
    return body + UPPER[sum % 26];
  }

  // Hollanda — BSN (11-proef)
  function nlBsn() {
    for (;;) {
      const d = [1 + randomInt(9), ...digitsOf(randDigits(7))];
      const last = d.reduce((acc, x, i) => acc + x * (9 - i), 0) % 11;
      if (last !== 10) return d.join('') + last;
    }
  }

  // Polonya — PESEL
  function plPesel() {
    const { y, m, d } = randomDate(1950, 2009);
    const body = pad(y % 100, 2) + pad(m + (y >= 2000 ? 20 : 0), 2) + pad(d, 2) + randDigits(4);
    const w = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
    const s = digitsOf(body).reduce((acc, x, i) => acc + x * w[i], 0);
    return body + ((10 - (s % 10)) % 10);
  }

  // Brezilya — CPF
  function brCpf() {
    for (;;) {
      const d = digitsOf(randDigits(9));
      if (d.every((x) => x === d[0])) continue;
      for (const len of [9, 10]) {
        const r = (d.slice(0, len).reduce((acc, x, i) => acc + x * (len + 1 - i), 0) * 10) % 11;
        d.push(r === 10 ? 0 : r);
      }
      const s = d.join('');
      return `${s.slice(0, 3)}.${s.slice(3, 6)}.${s.slice(6, 9)}-${s.slice(9)}`;
    }
  }

  // Çin — yerleşik kimlik kartı (ISO 7064 MOD 11-2)
  const CN_REGIONS = ['110101', '310101', '440106', '440305', '330106', '510104', '420102', '320102'];
  function cnResidentId() {
    const { y, m, d } = randomDate(1950, 2005);
    const body = CN_REGIONS[randomInt(CN_REGIONS.length)] + y + pad(m, 2) + pad(d, 2) + pad(1 + randomInt(999), 3);
    const w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const s = digitsOf(body).reduce((acc, x, i) => acc + x * w[i], 0);
    return body + '10X98765432'[s % 11];
  }

  // Hindistan — Aadhaar (Verhoeff)
  const VH_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];
  const VH_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
  ];
  const VH_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
  function verhoeffCheckDigit(payload) {
    let c = 0;
    digitsOf(payload)
      .reverse()
      .forEach((x, i) => {
        c = VH_D[c][VH_P[(i + 1) % 8][x]];
      });
    return VH_INV[c];
  }
  function inAadhaar() {
    const body = randomString('23456789', 1) + randDigits(10);
    const n = body + verhoeffCheckDigit(body);
    return `${n.slice(0, 4)} ${n.slice(4, 8)} ${n.slice(8)}`;
  }

  // Kanada — SIN (Luhn; ilk hane 0 veya 8 olmaz)
  function caSin() {
    const body = randomString('12345679', 1) + randDigits(7);
    const n = body + luhnCheckDigit(body);
    return `${n.slice(0, 3)} ${n.slice(3, 6)} ${n.slice(6)}`;
  }

  /* ------------------------------------------------------------------ */
  /* Katalog                                                             */
  /* ------------------------------------------------------------------ */
  /*
   * Her öğe:
   *   id     benzersiz kimlik
   *   short  butonda görünen kısa ad (string veya L(en, tr))
   *   title  popup başlığı ve erişilebilir ad: L(en, tr)
   *   re     çıktının TAMAMINI tarif eden regex kaynağı (butonda gösterilir, testlerde doğrulanır)
   *   gen    string | {parts, copy?} | Promise<...> döndürür
   *   ex     (yalnızca async üreticiler) butonda gösterilecek sabit örnek
   *   expect (isteğe bağlı) ek test bilgisi
   */

  const base64Length = (bytes) => 4 * Math.ceil(bytes / 3);
  const base64UrlLength = (bytes) => Math.ceil((bytes * 8) / 6);
  const base32Length = (bytes) => Math.ceil((bytes * 8) / 5);
  const base64Re = (bytes) => {
    const unpadded = Math.ceil((bytes * 4) / 3);
    return `[A-Za-z0-9+/]{${unpadded}}${'='.repeat(base64Length(bytes) - unpadded)}`;
  };

  const item = (id, short, title, re, gen, extra = {}) => ({ id, short, title, re, gen, ...extra });

  const CATEGORIES = [];
  const category = (id, name, need, rows) => CATEGORIES.push({ id, name, need, rows });

  /* --- Şifreler: her uzunluk × her karmaşıklık ayrı buton -------------- */

  const chars = (n) => L(`${n} chars`, `${n} karakter`);

  const PASSWORD_ROWS = [
    {
      key: 'pin',
      label: L('Digits only', 'Sadece rakam'),
      sets: [DIGITS],
      cls: '[0-9]',
      lengths: [4, 6, 8, 10, 12, 16],
      short: (n) => L(`${n} digits`, `${n} hane`),
      title: (n) => L(`${n}-digit numeric password / PIN — digits only`, `${n} haneli sayısal şifre / PIN kodu — sadece rakam`),
    },
    {
      key: 'lower',
      label: L('Lowercase', 'Küçük harf'),
      sets: [LOWER],
      cls: '[a-z]',
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => L(`${n}-character password — lowercase only (low complexity)`, `${n} karakterlik şifre — sadece küçük harf (düşük karmaşıklık)`),
    },
    {
      key: 'mixed',
      label: L('Upper + lower', 'Büyük + küçük'),
      sets: [LOWER, UPPER],
      cls: '[A-Za-z]',
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => L(`${n}-character password — mixed upper and lower case`, `${n} karakterlik şifre — büyük ve küçük harf karışık`),
    },
    {
      key: 'alnum',
      label: L('Letters + digits', 'Harf + rakam'),
      sets: [LOWER, UPPER, DIGITS],
      cls: '[A-Za-z0-9]',
      lengths: [8, 12, 16, 20, 24, 32, 40, 48, 64],
      title: (n) => L(`${n}-character alphanumeric password — upper/lower case + digits (medium complexity)`, `${n} karakterlik alfanumerik şifre — büyük/küçük harf + rakam (orta karmaşıklık)`),
    },
    {
      key: 'strong',
      label: L('+ basic symbols', '+ temel sembol'),
      sets: [LOWER, UPPER, DIGITS, SYM_BASIC],
      cls: '[A-Za-z0-9!@#$%^&*=+_-]',
      lengths: [8, 10, 12, 14, 16, 20, 24, 32, 40, 48, 64, 128],
      title: (n) => L(`${n}-character strong password — upper/lower case + digits + basic symbols (high complexity)`, `${n} karakterlik güçlü şifre — büyük/küçük harf + rakam + temel semboller (yüksek karmaşıklık)`),
    },
    {
      key: 'max',
      label: L('+ all symbols', '+ tüm semboller'),
      sets: [LOWER, UPPER, DIGITS, SYM_ALL],
      cls: '[!-~]',
      lengths: [8, 12, 16, 20, 24, 32, 48, 64, 128],
      title: (n) => L(`${n}-character password — all special characters (maximum complexity)`, `${n} karakterlik şifre — tüm özel karakterler dahil (maksimum karmaşıklık)`),
    },
    {
      key: 'clear',
      label: L('Unambiguous', 'Okunaklı'),
      sets: [LOWER_CLEAR, UPPER_CLEAR, DIGITS_CLEAR],
      cls: '[a-km-zA-HJ-NP-Z2-9]',
      lengths: [8, 10, 12, 16, 20, 24, 32],
      title: (n) => L(`${n}-character readable password — look-alike characters 0 O 1 l I excluded`, `${n} karakterlik okunaklı şifre — birbirine benzeyen 0 O 1 l I karakterleri hariç`),
    },
    {
      key: 'url',
      label: L('URL / DB safe', 'URL / DB güvenli'),
      sets: [LOWER, UPPER, DIGITS, URL_UNRESERVED_SYM],
      cls: '[A-Za-z0-9._~-]',
      lengths: [16, 20, 24, 32, 40, 48, 64],
      title: (n) => L(`${n}-character database / connection string password — characters that need no URL escaping`, `${n} karakterlik veritabanı / connection string şifresi — URL'de escape gerektirmeyen karakterler`),
    },
  ];

  category(
    'password',
    L('Passwords', 'Şifreler'),
    L(
      'Passwords people type: user accounts, admin panels, database users. Row = character set, button = length.',
      'İnsanların gireceği hesap şifreleri: kullanıcı, admin paneli, veritabanı kullanıcısı. Satır = karakter türü, buton = uzunluk.'
    ),
    PASSWORD_ROWS.map((row) => ({
      label: row.label,
      items: row.lengths.map((n) =>
        item(`pw-${row.key}-${n}`, row.short ? row.short(n) : chars(n), row.title(n), `${row.cls}{${n}}`, () => password(n, row.sets), {
          expect: { requiredSets: row.sets },
        })
      ),
    }))
  );

  /* --- Bit uzunluğuna göre rastgele değerler --------------------------- */

  const bitRow = (label, bitsList, key, title, re, gen, expect) => ({
    label,
    items: bitsList.map((bits) =>
      item(`${key}-${bits}`, `${bits} bit`, title(bits), re(bits / 8, bits), () => gen(bits / 8, bits), expect && expect(bits / 8))
    ),
  });

  category(
    'random',
    L('Random value (bits)', 'Rastgele değer (bit)'),
    L(
      'When a key / secret of a given bit length is needed. Row = format the target system expects, button = bit count.',
      'Belirli bit uzunluğunda anahtar / secret istendiğinde. Satır = hedef sistemin beklediği format, buton = bit sayısı.'
    ),
    [
      bitRow(
        'Hex',
        [32, 64, 96, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 4096],
        'hex',
        (bits) => L(`${bits}-bit random value — hex, lowercase`, `${bits} bit rastgele değer — Hex (onaltılık), küçük harf`),
        (bytes) => `[0-9a-f]{${bytes * 2}}`,
        (bytes) => toHex(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'hex' } })
      ),
      bitRow(
        L('HEX (upper)', 'HEX (büyük)'),
        [128, 256, 512],
        'hexu',
        (bits) => L(`${bits}-bit random value — UPPERCASE hex`, `${bits} bit rastgele değer — BÜYÜK HARF Hex`),
        (bytes) => `[0-9A-F]{${bytes * 2}}`,
        (bytes) => toHex(randomBytes(bytes)).toUpperCase()
      ),
      bitRow(
        'Base64',
        [64, 128, 192, 256, 384, 512, 1024, 2048],
        'b64',
        (bits) => L(`${bits}-bit random value — standard Base64 (padded)`, `${bits} bit rastgele değer — standart Base64 (padding'li)`),
        (bytes) => base64Re(bytes),
        (bytes) => toBase64(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'base64' } })
      ),
      bitRow(
        'Base64URL',
        [64, 128, 192, 256, 384, 512, 1024],
        'b64url',
        (bits) => L(`${bits}-bit random value — URL-safe Base64URL (unpadded)`, `${bits} bit rastgele değer — URL-safe Base64URL (padding'siz)`),
        (bytes) => `[A-Za-z0-9_-]{${base64UrlLength(bytes)}}`,
        (bytes) => toBase64Url(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'base64url' } })
      ),
      bitRow(
        'Base32',
        [80, 128, 160, 256],
        'b32',
        (bits) => L(`${bits}-bit random value — Base32 (RFC 4648, unpadded)`, `${bits} bit rastgele değer — Base32 (RFC 4648, padding'siz)`),
        (bytes) => `[A-Z2-7]{${base32Length(bytes)}}`,
        (bytes) => toBase32(randomBytes(bytes))
      ),
      bitRow(
        'Base62',
        [64, 128, 192, 256, 384, 512],
        'b62',
        (bits) => L(`Random token with ${bits} bits of entropy — Base62 (letters and digits only)`, `${bits} bit entropili rastgele token — Base62 (sadece harf ve rakam)`),
        (_, bits) => `[A-Za-z0-9]{${Math.ceil(bits / Math.log2(62))}}`,
        (_, bits) => randomString(BASE62, Math.ceil(bits / Math.log2(62)))
      ),
    ]
  );

  /* --- Benzersiz kimlikler (ID) ---------------------------------------- */

  const UUID4 = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';

  category('id', L('Identifiers (ID)', 'Kimlikler (ID)'), L('Record, URL, order IDs · not secret', "Kayıt, URL, sipariş ID'si · gizli değildir"), [
    {
      items: [
        item('uuid-v4', 'UUID v4', L('UUID v4 — random universally unique identifier (RFC 9562, lowercase)', 'UUID v4 — rastgele evrensel benzersiz kimlik (RFC 9562, küçük harf)'), UUID4, uuidV4),
        item('uuid-v4-upper', L('UUID v4 UPPER', 'UUID v4 BÜYÜK'), L('UUID v4 — UPPERCASE format', 'UUID v4 — BÜYÜK HARF formatında'), UUID4.toUpperCase(), () => uuidV4().toUpperCase()),
        item('uuid-v4-compact', L('UUID no dashes', 'UUID tiresiz'), L('UUID v4 — compact format without dashes (32 hex characters)', 'UUID v4 — tiresiz kompakt format (32 hex karakter)'), '[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}', () => uuidV4().replace(/-/g, '')),
        item('guid', '.NET GUID', L('GUID — Microsoft / .NET format with braces {UUID v4}', 'GUID — Microsoft / .NET formatında süslü parantezli {UUID v4}'), String.raw`\{` + UUID4.toUpperCase() + String.raw`\}`, () => `{${uuidV4().toUpperCase()}}`),
        item('uuid-v7', 'UUID v7', L('UUID v7 — time-ordered, sortable UUID (RFC 9562)', 'UUID v7 — zaman damgalı, sıralanabilir UUID (RFC 9562)'), '[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', uuidV7),
        item('uuid-v4-x10', '10× UUID v4', L('10 × UUID v4 — one per line (bulk)', '10 adet UUID v4 — her satırda bir tane (toplu üretim)'), String.raw`([0-9a-f-]{36}\n){9}[0-9a-f-]{36}`, () => Array.from({ length: 10 }, uuidV4).join('\n')),
        item('ulid', 'ULID', L('ULID — sortable unique identifier (26 characters, Crockford Base32)', 'ULID — sıralanabilir benzersiz kimlik (26 karakter, Crockford Base32)'), '[0-7][0-9A-HJKMNP-TV-Z]{25}', ulid),
        item('ksuid', 'KSUID', L('KSUID — K-Sortable Unique ID (27 characters, Base62)', 'KSUID — K-Sortable Unique ID (27 karakter, Base62)'), '[0-9A-Za-z]{27}', ksuid),
        item('nanoid-21', 'NanoID', L('NanoID — URL-friendly unique identifier (21 characters)', 'NanoID — URL-dostu benzersiz kimlik (21 karakter)'), '[A-Za-z0-9_-]{21}', () => randomString(NANOID, 21)),
        item('nanoid-10', L('Short NanoID', 'Kısa NanoID'), L('Short ID — 10-character NanoID (short links, slugs, order references)', 'Kısa ID — 10 karakterlik NanoID (kısa link, slug, sipariş referansı)'), '[A-Za-z0-9_-]{10}', () => randomString(NANOID, 10)),
        item('objectid', 'Mongo ObjectId', L('MongoDB ObjectId — 24 hex characters (4-byte timestamp + 8 random bytes)', 'MongoDB ObjectId — 24 hex karakter (4 bayt zaman damgası + 8 bayt rastgele)'), '[0-9a-f]{24}', objectId),
        item('snowflake', 'Snowflake', L('Snowflake ID — 64-bit time-ordered numeric ID (Twitter/X format)', 'Snowflake ID — 64 bit zaman sıralı sayısal kimlik (Twitter/X formatı)'), '[1-9][0-9]{17,18}', snowflake),
      ],
    },
  ]);

  /* --- Ulusal kimlik numaraları ---------------------------------------- */

  const nat = (id, short, en, tr, re, gen) =>
    item(id, short, L(`${en} · random test value`, `${tr} · rastgele test değeri`), re, gen, { expect: { national: id } });

  category('national', L('National ID numbers', 'Ulusal kimlik no'), L('Test data · valid checksum, random', 'Test verisi · checksum geçerli, rastgele'), [
    {
      items: [
        nat('nid-tr', 'TR TC Kimlik', 'Türkiye — T.C. Kimlik No (11 digits, valid checksum)', 'Türkiye — T.C. Kimlik No (11 hane, algoritması geçerli)', '[1-9][0-9]{10}', trKimlik),
        nat('nid-us', 'US SSN', 'United States — Social Security Number (SSN)', 'ABD — Social Security Number (SSN)', '[0-8][0-9]{2}-[0-9]{2}-[0-9]{4}', usSsn),
        nat('nid-uk', 'UK NINO', 'United Kingdom — National Insurance Number (NINO)', 'Birleşik Krallık — National Insurance Number (NINO)', '[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] [0-9]{2} [0-9]{2} [0-9]{2} [A-D]', ukNino),
        nat('nid-de', 'DE Steuer-ID', 'Germany — Steuer-IdNr (tax ID, ISO 7064 check digit)', 'Almanya — Steuer-IdNr (vergi kimlik no, ISO 7064 kontrol hanesi)', '[1-9][0-9]{10}', deSteuerId),
        nat('nid-fr', 'FR NIR', 'France — NIR / social security number (mod-97 key)', 'Fransa — NIR / sosyal güvenlik numarası (mod 97 anahtarı)', '[12] [0-9]{2} [01][0-9] [0-9]{2} [0-9]{3} [0-9]{3} [0-9]{2}', frNir),
        nat('nid-es', 'ES DNI', 'Spain — DNI (8 digits + check letter)', 'İspanya — DNI (8 hane + kontrol harfi)', '[0-9]{8}[TRWAGMYFPDXBNJZSQVHLCKE]', esDni),
        nat('nid-it', 'IT Codice Fiscale', 'Italy — Codice Fiscale (16 characters, valid check character)', 'İtalya — Codice Fiscale (16 karakter, kontrol karakteri geçerli)', '[A-Z]{6}[0-9]{2}[ABCDEHLMPRST][0-7][0-9][A-M][0-9]{3}[A-Z]', itCodiceFiscale),
        nat('nid-nl', 'NL BSN', 'Netherlands — BSN (9 digits, 11-proof)', 'Hollanda — BSN (9 hane, 11-proef kontrolü)', '[1-9][0-9]{8}', nlBsn),
        nat('nid-pl', 'PL PESEL', 'Poland — PESEL (11 digits, birth date + check digit)', 'Polonya — PESEL (11 hane, doğum tarihi + kontrol hanesi)', '[0-9]{11}', plPesel),
        nat('nid-br', 'BR CPF', 'Brazil — CPF (11 digits, two check digits)', 'Brezilya — CPF (11 hane, iki kontrol hanesi)', String.raw`[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}`, brCpf),
        nat('nid-cn', L('CN Resident ID', 'CN Kimlik No'), 'China — Resident Identity Card number (18 characters, ISO 7064 MOD 11-2)', 'Çin — Yerleşik kimlik kartı numarası (18 karakter, ISO 7064 MOD 11-2)', '[1-9][0-9]{16}[0-9X]', cnResidentId),
        nat('nid-in', 'IN Aadhaar', 'India — Aadhaar number (12 digits, Verhoeff check digit)', 'Hindistan — Aadhaar numarası (12 hane, Verhoeff kontrol hanesi)', '[2-9][0-9]{3} [0-9]{4} [0-9]{4}', inAadhaar),
        nat('nid-ca', 'CA SIN', 'Canada — Social Insurance Number (SIN, Luhn check)', 'Kanada — Social Insurance Number (SIN, Luhn kontrolü)', '[1-79][0-9]{2} [0-9]{3} [0-9]{3}', caSin),
      ],
    },
  ]);

  /* --- API anahtarları ve oturum token'ları ---------------------------- */

  category('api', L('API & session', 'API & oturum'), L('Service access, sessions, email links', 'Servis erişimi, oturum, e-posta linki'), [
    {
      items: [
        item('apikey-32', 'API key 32', L('API key — 32 characters Base62 (general purpose)', 'API anahtarı — 32 karakter Base62 (genel amaçlı)'), '[A-Za-z0-9]{32}', () => randomString(BASE62, 32)),
        item('apikey-64', 'API key 64', L('API key — 64 characters Base62 (high security)', 'API anahtarı — 64 karakter Base62 (yüksek güvenlik)'), '[A-Za-z0-9]{64}', () => randomString(BASE62, 64)),
        item('apikey-sk', 'sk_ secret', L('Prefixed secret API key — sk_ + 48 characters (secret key format)', "Prefix'li gizli API anahtarı — sk_ + 48 karakter (secret key formatı)"), 'sk_[A-Za-z0-9]{48}', () => 'sk_' + randomString(BASE62, 48)),
        item('apikey-pk', 'pk_ public', L('Prefixed public / publishable API key — pk_ + 32 characters', "Prefix'li public / yayınlanabilir API anahtarı — pk_ + 32 karakter"), 'pk_[A-Za-z0-9]{32}', () => 'pk_' + randomString(BASE62, 32)),
        item('bearer', 'Access token', L('Bearer access token — 256 bit, Base64URL (for the Authorization: Bearer header)', 'Bearer access token — 256 bit, Base64URL (Authorization: Bearer başlığı için)'), '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
        item('refresh', 'Refresh token', L('Refresh token — 512 bit, Base64URL (long-lived)', "Refresh token — 512 bit, Base64URL (uzun ömürlü yenileme token'ı)"), '[A-Za-z0-9_-]{86}', () => toBase64Url(randomBytes(64))),
        item('session-id', 'Session ID', L('Session ID — 128 bit, hex (OWASP: at least 64 bits)', 'Oturum (session) kimliği — 128 bit, hex (OWASP önerisi: en az 64 bit)'), '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('csrf', 'CSRF token', L('CSRF / XSRF protection token — 256 bit, hex', "CSRF / XSRF koruma token'ı — 256 bit, hex"), '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('email-token', L('Email / reset', 'E-posta / reset'), L('Email verification / password reset / magic link token — 256 bit, URL-safe', "E-posta doğrulama / şifre sıfırlama / magic link token'ı — 256 bit, URL-safe"), '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
        item('whsec', 'Webhook secret', L('Webhook signing secret — whsec_ + 32 bytes Base64 (Standard Webhooks format)', "Webhook imzalama secret'ı — whsec_ + 32 bayt Base64 (Standard Webhooks formatı)"), 'whsec_[A-Za-z0-9+/]{43}=', () => 'whsec_' + toBase64(randomBytes(32))),
        item('basic-auth', 'Basic Auth', L('HTTP Basic Auth — random username + password + ready Authorization header', 'HTTP Basic Auth — rastgele kullanıcı adı + şifre + hazır Authorization başlığı'), String.raw`user_[a-z0-9]{8}:[A-Za-z0-9]{24}\nAuthorization: Basic [A-Za-z0-9+/]+={0,2}`, basicAuth),
      ],
    },
  ]);

  /* --- JWT ve OAuth ---------------------------------------------------- */

  category('auth', 'JWT & OAuth', L('Token signing, OAuth flows', 'Token imzalama, OAuth akışları'), [
    {
      items: [
        item('jwt-hs256', 'JWT HS256', L('JWT HS256 signing secret — 256 bit (32 bytes), Base64', "JWT HS256 imzalama secret'ı — 256 bit (32 bayt), Base64"), base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('jwt-hs384', 'JWT HS384', L('JWT HS384 signing secret — 384 bit (48 bytes), Base64', "JWT HS384 imzalama secret'ı — 384 bit (48 bayt), Base64"), base64Re(48), () => toBase64(randomBytes(48)), { expect: { bytes: 48, decode: 'base64' } }),
        item('jwt-hs512', 'JWT HS512', L('JWT HS512 signing secret — 512 bit (64 bytes), Base64', "JWT HS512 imzalama secret'ı — 512 bit (64 bayt), Base64"), base64Re(64), () => toBase64(randomBytes(64)), { expect: { bytes: 64, decode: 'base64' } }),
        item('oauth-client', 'OAuth client', L('OAuth 2.0 client_id + client_secret pair', 'OAuth 2.0 client_id + client_secret çifti'), String.raw`client_id=[0-9a-f-]{36}\nclient_secret=[A-Za-z0-9_-]{43}`, oauthClient),
        item('pkce', 'PKCE', L('OAuth 2.0 PKCE code_verifier + code_challenge (S256, RFC 7636)', 'OAuth 2.0 PKCE code_verifier + code_challenge (S256, RFC 7636)'), String.raw`code_verifier=[A-Za-z0-9_-]{43}\ncode_challenge=[A-Za-z0-9_-]{43}\ncode_challenge_method=S256`, pkce, { ex: 'code_verifier=… code_challenge=…' }),
        item('oauth-state', 'state / nonce', L('OAuth 2.0 state / OpenID Connect nonce parameter — 256 bit, Base64URL', 'OAuth 2.0 state / OpenID Connect nonce parametresi — 256 bit, Base64URL'), '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
      ],
    },
  ]);

  /* --- Uygulama / framework / altyapı config secret'ları --------------- */

  const WP_CLASS = String.raw`[A-Za-z0-9!@#$%^&*()_ \[\]{}<>~\`+=,.;:/?|-]`;
  const WP_LINE = String.raw`define\( '[A-Z_]+', +'${WP_CLASS}{64}' \);`;

  category('config', L('App config', 'Uygulama config'), L('Framework .env and k8s secrets', "Framework .env ve k8s secret'ları"), [
    {
      items: [
        item('laravel', 'Laravel APP_KEY', L('Laravel APP_KEY — base64:-prefixed 32-byte key (php artisan key:generate equivalent)', 'Laravel APP_KEY — base64: önekli 32 bayt anahtar (php artisan key:generate eşdeğeri)'), 'base64:[A-Za-z0-9+/]{43}=', () => 'base64:' + toBase64(randomBytes(32))),
        item('django', 'Django SECRET_KEY', L('Django SECRET_KEY — 50 characters (get_random_secret_key alphabet)', 'Django SECRET_KEY — 50 karakter (get_random_secret_key alfabesi)'), '[a-z0-9!@#$%^&*(=+)_-]{50}', () => randomString(DJANGO, 50)),
        item('rails', 'Rails secret_key_base', L('Ruby on Rails secret_key_base — 128 hex characters (bin/rails secret equivalent)', 'Ruby on Rails secret_key_base — 128 hex karakter (bin/rails secret eşdeğeri)'), '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('symfony', 'Symfony APP_SECRET', L('Symfony APP_SECRET — 32 hex characters (16 bytes)', 'Symfony APP_SECRET — 32 hex karakter (16 bayt)'), '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('phoenix', 'Phoenix secret', L('Phoenix (Elixir) secret_key_base — 64 characters (mix phx.gen.secret equivalent)', 'Phoenix (Elixir) secret_key_base — 64 karakter (mix phx.gen.secret eşdeğeri)'), '[A-Za-z0-9+/]{64}', () => toBase64(randomBytes(64)).slice(0, 64)),
        item('flask', 'Flask SECRET_KEY', L('Flask SECRET_KEY — 64 hex characters (secrets.token_hex(32) equivalent)', 'Flask SECRET_KEY — 64 hex karakter (secrets.token_hex(32) eşdeğeri)'), '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('express', 'Express session', L('Express.js express-session / cookie-parser secret — 64 bytes, hex', "Express.js express-session / cookie-parser secret'ı — 64 bayt, hex"), '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('authjs', 'Auth.js SECRET', L('Auth.js / NextAuth.js AUTH_SECRET — 32 bytes Base64 (openssl rand -base64 32 equivalent)', 'Auth.js / NextAuth.js AUTH_SECRET — 32 bayt Base64 (openssl rand -base64 32 eşdeğeri)'), base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('fernet', 'Fernet key', L('Python cryptography Fernet key — 32 bytes URL-safe Base64 (Fernet.generate_key() equivalent)', 'Python cryptography Fernet anahtarı — 32 bayt URL-safe Base64 (Fernet.generate_key() eşdeğeri)'), '[A-Za-z0-9_-]{43}=', () => toBase64UrlPadded(randomBytes(32))),
        item('wordpress', 'WordPress salts', L('WordPress wp-config.php security keys and salts — 8-line define block', "WordPress wp-config.php güvenlik anahtarları ve salt'ları — 8 satırlık define bloğu"), String.raw`(${WP_LINE}\n){7}${WP_LINE}`, wordpressSalts),
        item('aspnet-machinekey', 'ASP.NET machineKey', L('ASP.NET machineKey — validationKey (HMACSHA256) + decryptionKey (AES-256) web.config element', 'ASP.NET machineKey — validationKey (HMACSHA256) + decryptionKey (AES-256) web.config elemanı'), String.raw`<machineKey validationKey="[0-9A-F]{128}"\n +decryptionKey="[0-9A-F]{64}"\n +validation="HMACSHA256" decryption="AES" />`, aspNetMachineKey),
        item('k8s-secret', 'K8s Secret', L('Kubernetes Secret manifest — random password + Base64-encoded data field (YAML)', 'Kubernetes Secret manifesti — rastgele şifre + Base64 kodlanmış data alanı (YAML)'), String.raw`apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\ntype: Opaque\ndata:\n  password: [A-Za-z0-9+/]{43}=`, k8sSecret),
        item('kubeadm-token', 'kubeadm token', L('Kubernetes kubeadm bootstrap token — [a-z0-9]{6}.[a-z0-9]{16} format', 'Kubernetes kubeadm bootstrap token — [a-z0-9]{6}.[a-z0-9]{16} formatında'), String.raw`[a-z0-9]{6}\.[a-z0-9]{16}`, () => `${randomString(LOWER + DIGITS, 6)}.${randomString(LOWER + DIGITS, 16)}`),
      ],
    },
  ]);

  /* --- Simetrik kriptografi -------------------------------------------- */

  category('crypto', L('Encryption keys', 'Şifreleme anahtarı'), L('Data encryption (AES) and MAC (HMAC)', 'Veri şifreleme (AES) ve imza (HMAC)'), [
    {
      items: [
        item('aes128', 'AES-128', L('AES-128 encryption key — 128 bit (16 bytes), hex', 'AES-128 şifreleme anahtarı — 128 bit (16 bayt), hex'), '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('aes192', 'AES-192', L('AES-192 encryption key — 192 bit (24 bytes), hex', 'AES-192 şifreleme anahtarı — 192 bit (24 bayt), hex'), '[0-9a-f]{48}', () => toHex(randomBytes(24))),
        item('aes256', 'AES-256', L('AES-256 encryption key — 256 bit (32 bytes), hex', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), hex'), '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('aes256-b64', 'AES-256 Base64', L('AES-256 encryption key — 256 bit (32 bytes), Base64', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), Base64'), base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('aes256cbc-keyiv', 'AES-CBC key + IV', L('AES-256-CBC key + IV pair — hex (for openssl enc -K / -iv)', 'AES-256-CBC anahtar + IV çifti — hex (openssl enc -K / -iv için)'), String.raw`key=[0-9a-f]{64}\niv=[0-9a-f]{32}`, aesCbcKeyIv),
        item('gcm-nonce', 'GCM nonce', L('AES-GCM nonce / IV — 96 bit (12 bytes), hex · use a new nonce for every encryption', 'AES-GCM nonce / IV — 96 bit (12 bayt), hex · her şifrelemede yeni nonce kullanın'), '[0-9a-f]{24}', () => toHex(randomBytes(12))),
        item('cbc-iv', 'CBC / CTR IV', L('AES-CBC / AES-CTR initialization vector (IV) — 128 bit (16 bytes), hex', 'AES-CBC / AES-CTR başlangıç vektörü (IV) — 128 bit (16 bayt), hex'), '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('chacha-key', 'ChaCha20 key', L('ChaCha20-Poly1305 key — 256 bit (32 bytes), hex', 'ChaCha20-Poly1305 anahtarı — 256 bit (32 bayt), hex'), '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('xchacha-nonce', 'XChaCha nonce', L('XChaCha20-Poly1305 nonce — 192 bit (24 bytes), hex', 'XChaCha20-Poly1305 nonce — 192 bit (24 bayt), hex'), '[0-9a-f]{48}', () => toHex(randomBytes(24))),
        item('hmac256', 'HMAC-SHA256', L('HMAC-SHA256 key — 256 bit (32 bytes), hex', 'HMAC-SHA256 anahtarı — 256 bit (32 bayt), hex'), '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('hmac512', 'HMAC-SHA512', L('HMAC-SHA512 key — 512 bit (64 bytes), hex', 'HMAC-SHA512 anahtarı — 512 bit (64 bayt), hex'), '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('salt', 'Salt', L('Password hashing salt — 128 bit (16 bytes), Base64 (Argon2 / scrypt / PBKDF2)', "Şifre hash'leme salt'ı — 128 bit (16 bayt), Base64 (Argon2 / scrypt / PBKDF2)"), base64Re(16), () => toBase64(randomBytes(16)), { expect: { bytes: 16, decode: 'base64' } }),
        item('pepper', 'Pepper', L('Password hashing pepper — 256 bit (32 bytes), Base64 (secret kept apart from the database)', "Şifre hash'leme pepper'ı — 256 bit (32 bayt), Base64 (veritabanından ayrı saklanan gizli anahtar)"), base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
      ],
    },
  ]);

  /* --- Asimetrik anahtar çiftleri ve SSH ------------------------------- */

  const PEM_PAIR_RE = String.raw`-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PRIVATE KEY-----\n-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n`;
  const PEM_EX = '-----BEGIN PRIVATE KEY----- MIIE…';
  const JWK_RE = String.raw`\{\n  "kid": "[A-Za-z0-9_-]{16}",[\s\S]+\}\n\n\{\n  "keys": \[[\s\S]+\]\n\}\n`;
  const SSH_RE = (type, prefix) =>
    String.raw`-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+\n-----END OPENSSH PRIVATE KEY-----\n\n${type} ${prefix}[A-Za-z0-9+/]+={0,2}\n`;
  const SSH_EX = '-----BEGIN OPENSSH PRIVATE KEY----- b3Bl…';
  const ECDSA = (curve) => ({ name: 'ECDSA', namedCurve: curve });
  const pair = (en, tr) => L(`${en} key pair — PEM (PKCS#8 private + SPKI public)`, `${tr} anahtar çifti — PEM (PKCS#8 private + SPKI public)`);

  category('keypair', L('Key pairs', 'Anahtar çifti'), L('Signing, TLS, JWT RS/ES, SSH access', 'İmza, TLS, JWT RS/ES, SSH erişimi'), [
    {
      items: [
        item('rsa2048', 'RSA 2048', pair('RSA 2048-bit', 'RSA 2048 bit'), PEM_PAIR_RE, () => pemKeyPair(RSA(2048)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('rsa3072', 'RSA 3072', pair('RSA 3072-bit', 'RSA 3072 bit'), PEM_PAIR_RE, () => pemKeyPair(RSA(3072)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('rsa4096', 'RSA 4096', pair('RSA 4096-bit', 'RSA 4096 bit'), PEM_PAIR_RE, () => pemKeyPair(RSA(4096)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('p256', 'ECDSA P-256', pair('ECDSA P-256 (secp256r1, JWT ES256)', 'ECDSA P-256 (secp256r1, JWT ES256)'), PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-256')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('p384', 'ECDSA P-384', pair('ECDSA P-384 (secp384r1, JWT ES384)', 'ECDSA P-384 (secp384r1, JWT ES384)'), PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-384')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('p521', 'ECDSA P-521', pair('ECDSA P-521 (secp521r1, JWT ES512)', 'ECDSA P-521 (secp521r1, JWT ES512)'), PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-521')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('ed25519', 'Ed25519', pair('Ed25519 (EdDSA signing)', 'Ed25519 (EdDSA imzalama)'), PEM_PAIR_RE, () => pemKeyPair({ name: 'Ed25519' }), { ex: PEM_EX, expect: { kind: 'pem-ed' } }),
        item('x25519', 'X25519', pair('X25519 (ECDH key exchange)', 'X25519 (ECDH anahtar değişimi)'), PEM_PAIR_RE, () => pemKeyPair({ name: 'X25519' }, ['deriveBits']), { ex: PEM_EX, expect: { kind: 'pem-x' } }),
        item('jwk-rs256', 'JWK RS256', L('JWK key pair — RS256 (RSA 2048), private JWK + public JWKS', 'JWK anahtar çifti — RS256 (RSA 2048), private JWK + public JWKS'), JWK_RE, () => jwkKeyPair(RSA(2048), 'RS256'), { ex: '{ "kid": "…", "kty": "RSA", … }', expect: { kind: 'jwk' } }),
        item('jwk-es256', 'JWK ES256', L('JWK key pair — ES256 (ECDSA P-256), private JWK + public JWKS', 'JWK anahtar çifti — ES256 (ECDSA P-256), private JWK + public JWKS'), JWK_RE, () => jwkKeyPair(ECDSA('P-256'), 'ES256'), { ex: '{ "kid": "…", "kty": "EC", … }', expect: { kind: 'jwk' } }),
        item('ssh-ed25519', 'SSH Ed25519', L('SSH key pair — Ed25519 (OpenSSH private key + ssh-ed25519 public key, no passphrase)', 'SSH anahtar çifti — Ed25519 (OpenSSH private key + ssh-ed25519 public key, parolasız)'), SSH_RE('ssh-ed25519', 'AAAAC3NzaC1lZDI1NTE5'), sshEd25519, { ex: SSH_EX, expect: { kind: 'ssh' } }),
        item('ssh-rsa3072', 'SSH RSA 3072', L('SSH key pair — RSA 3072-bit (OpenSSH private key + ssh-rsa public key, no passphrase)', 'SSH anahtar çifti — RSA 3072 bit (OpenSSH private key + ssh-rsa public key, parolasız)'), SSH_RE('ssh-rsa', 'AAAAB3NzaC1yc2E'), () => sshRsa(3072), { ex: SSH_EX, expect: { kind: 'ssh' } }),
        item('ssh-rsa4096', 'SSH RSA 4096', L('SSH key pair — RSA 4096-bit (OpenSSH private key + ssh-rsa public key, no passphrase)', 'SSH anahtar çifti — RSA 4096 bit (OpenSSH private key + ssh-rsa public key, parolasız)'), SSH_RE('ssh-rsa', 'AAAAB3NzaC1yc2E'), () => sshRsa(4096), { ex: SSH_EX, expect: { kind: 'ssh' } }),
      ],
    },
  ]);

  /* --- Kodlar: 2FA, kurtarma, lisans, davet, Wi-Fi --------------------- */

  const RC = '[a-hjkmnp-z2-9]';
  const LC = '[A-HJ-NP-Z2-9]';

  category('codes', L('Codes', 'Kodlar'), L('2FA, recovery, license, invite, Wi-Fi', '2FA, kurtarma, lisans, davet, Wi-Fi'), [
    {
      items: [
        item('totp-secret', 'TOTP secret', L('TOTP 2FA secret — 160 bit Base32 (Google Authenticator / Authy compatible, RFC 6238)', "TOTP 2FA secret'ı — 160 bit Base32 (Google Authenticator / Authy uyumlu, RFC 6238)"), '[A-Z2-7]{32}', () => toBase32(randomBytes(20))),
        item('totp-uri', 'TOTP URI', L('TOTP otpauth:// URI — 2FA setup link ready to turn into a QR code', 'TOTP otpauth:// URI — QR koda dönüştürülmeye hazır 2FA kurulum linki'), String.raw`otpauth://totp/[^?]+\?secret=[A-Z2-7]{32}&issuer=[^&]+&algorithm=SHA1&digits=6&period=30`, totpUri),
        item('otp6', L('OTP 6 digits', 'OTP 6 hane'), L('6-digit one-time verification code (OTP / SMS / email code)', '6 haneli tek kullanımlık doğrulama kodu (OTP / SMS / e-posta kodu)'), '[0-9]{6}', () => randomString(DIGITS, 6)),
        item('otp8', L('OTP 8 digits', 'OTP 8 hane'), L('8-digit one-time verification code (OTP)', '8 haneli tek kullanımlık doğrulama kodu (OTP)'), '[0-9]{8}', () => randomString(DIGITS, 8)),
        item('recovery', L('Recovery codes', 'Kurtarma kodları'), L('2FA backup recovery codes — 10 codes, xxxxx-xxxxx format', '2FA yedek kurtarma kodları — 10 adet, xxxxx-xxxxx formatında'), `(${RC}{5}-${RC}{5}\\n){9}${RC}{5}-${RC}{5}`, () => Array.from({ length: 10 }, () => grouped(RECOVERY, 2, 5)).join('\n')),
        item('license', L('License key', 'Lisans anahtarı'), L('License / product key — XXXXX-XXXXX-XXXXX-XXXXX-XXXXX format', 'Lisans / ürün anahtarı — XXXXX-XXXXX-XXXXX-XXXXX-XXXXX formatında'), `(${LC}{5}-){4}${LC}{5}`, () => grouped(CODE_CLEAR, 5, 5)),
        item('invite', L('Invite code', 'Davet kodu'), L('Invite / referral code — 8 characters, uppercase + digits (look-alikes excluded)', 'Davet / referans kodu — 8 karakter, büyük harf + rakam (benzer karakterler hariç)'), `${LC}{8}`, () => randomString(CODE_CLEAR, 8)),
        item('wifi-63', 'Wi-Fi 63', L('Wi-Fi WPA2 / WPA3 passphrase — 63 characters (maximum allowed length)', 'Wi-Fi WPA2 / WPA3 parolası — 63 karakter (izin verilen maksimum uzunluk)'), '[A-Za-z0-9!@#$%^&*=+_-]{63}', () => password(63, [LOWER, UPPER, DIGITS, SYM_BASIC]), { expect: { requiredSets: [LOWER, UPPER, DIGITS, SYM_BASIC] } }),
        item('wifi-guest', L('Wi-Fi guest', 'Wi-Fi misafir'), L('Wi-Fi guest network passphrase — 16 characters, readable and easy to type (xxxx-xxxx-xxxx-xxxx)', 'Wi-Fi misafir ağı parolası — 16 karakter, okunaklı ve kolay yazılır (xxxx-xxxx-xxxx-xxxx)'), `(${RC}{4}-){3}${RC}{4}`, () => grouped(RECOVERY, 4, 4)),
      ],
    },
  ]);

  root.SecretGen = {
    CATEGORIES,
    allItems: () => CATEGORIES.flatMap((c) => c.rows.flatMap((r) => r.items)),
    // Testler için dışa açılan yardımcılar
    internals: {
      randomInt,
      randomString,
      randomBytes,
      toHex,
      toBase64,
      toBase64Url,
      fromBase64Url,
      toBase32,
      bytesToBigInt,
      verhoeffCheckDigit,
      luhnCheckDigit,
      KSUID_EPOCH,
      TWITTER_EPOCH,
      CROCKFORD32,
      BASE62,
    },
  };
})(globalThis);
