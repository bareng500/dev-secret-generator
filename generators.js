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
      throw new Error(
        'Bu üretici Web Crypto SubtleCrypto gerektirir. Sayfayı HTTPS, localhost veya yerel dosya olarak açın.'
      );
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
        { label: 'Private key (PKCS#8 PEM) — gizli tutun', value: privatePem },
        { label: 'Public key (SPKI PEM) — paylaşılabilir', value: publicPem },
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
        { label: 'Private JWK — gizli tutun', value: privText },
        { label: 'Public JWKS — /.well-known/jwks.json olarak yayınlanabilir', value: jwksText },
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
        { label: `Private key (~/.ssh/${fileName}) — gizli tutun`, value: privateKey },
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
        { label: 'code_verifier (istemcide saklayın, token isteğinde gönderin)', value: verifier },
        { label: 'code_challenge (yetkilendirme isteğinde gönderin)', value: challenge },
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
        { label: 'Kullanıcı adı', value: user },
        { label: 'Şifre', value: pass },
        { label: 'HTTP başlığı', value: header },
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
        { label: 'client_secret — gizli tutun', value: clientSecret },
      ],
      copy: `client_id=${clientId}\nclient_secret=${clientSecret}`,
    };
  }

  function aesCbcKeyIv() {
    const key = toHex(randomBytes(32));
    const iv = toHex(randomBytes(16));
    return {
      parts: [
        { label: 'Anahtar (-K) — 256 bit', value: key },
        { label: 'IV (-iv) — 128 bit', value: iv },
      ],
      copy: `key=${key}\niv=${iv}`,
    };
  }

  function k8sSecret() {
    const raw = randomString(BASE62, 32);
    const b64 = toBase64(enc.encode(raw));
    return {
      parts: [
        {
          label: 'Secret manifesti (YAML)',
          value:
            'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\ntype: Opaque\n' +
            `data:\n  password: ${b64}`,
        },
        { label: 'Ham (decode edilmiş) değer', value: raw },
      ],
    };
  }

  function totpUri() {
    const secret = toBase32(randomBytes(20));
    const uri =
      `otpauth://totp/Uygulamam:kullanici%40ornek.com?secret=${secret}` +
      '&issuer=Uygulamam&algorithm=SHA1&digits=6&period=30';
    return {
      parts: [
        { label: 'otpauth URI (Uygulamam ve kullanici@ornek.com kısımlarını değiştirin)', value: uri },
        { label: 'Secret (Base32)', value: secret },
      ],
      copy: uri,
    };
  }

  const grouped = (alphabet, groups, size, sep = '-') =>
    Array.from({ length: groups }, () => randomString(alphabet, size)).join(sep);

  /* ------------------------------------------------------------------ */
  /* Katalog                                                             */
  /* ------------------------------------------------------------------ */

  const bitsOf = (poolSize, length) => Math.floor(Math.log2(poolSize) * length);
  const base64Length = (bytes) => 4 * Math.ceil(bytes / 3);
  const base64UrlLength = (bytes) => Math.ceil((bytes * 8) / 6);
  const base32Length = (bytes) => Math.ceil((bytes * 8) / 5);

  const GROUPS = [];

  /**
   * @param {string} id      benzersiz kimlik (testlerde kullanılır)
   * @param {string} title   buton başlığı
   * @param {string} detail  buton alt satırı
   * @param {Function} gen   string | {parts, copy?} | Promise<...> döndürür
   * @param {object} [expect] testler için beklenen biçim
   */
  const item = (id, title, detail, gen, expect) => ({ id, title, detail, gen, expect });

  function addGroup(family, items) {
    GROUPS.push({ family, items });
  }

  /* --- Şifreler: her uzunluk × her karmaşıklık ayrı buton -------------- */

  const PASSWORD_GROUPS = [
    {
      key: 'pin',
      sets: [DIGITS],
      lengths: [4, 6, 8, 10, 12, 16],
      title: (n) => `${n} haneli sayısal şifre / PIN kodu — sadece rakam`,
      pool: 'Karakterler: 0-9',
    },
    {
      key: 'lower',
      sets: [LOWER],
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik şifre — sadece küçük harf (düşük karmaşıklık)`,
      pool: 'Karakterler: a-z',
    },
    {
      key: 'mixed',
      sets: [LOWER, UPPER],
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik şifre — büyük ve küçük harf karışık`,
      pool: 'Karakterler: a-z A-Z',
    },
    {
      key: 'alnum',
      sets: [LOWER, UPPER, DIGITS],
      lengths: [8, 12, 16, 20, 24, 32, 40, 48, 64],
      title: (n) => `${n} karakterlik alfanumerik şifre — büyük/küçük harf + rakam (orta karmaşıklık)`,
      pool: 'Karakterler: a-z A-Z 0-9',
    },
    {
      key: 'strong',
      sets: [LOWER, UPPER, DIGITS, SYM_BASIC],
      lengths: [8, 10, 12, 14, 16, 20, 24, 32, 40, 48, 64, 128],
      title: (n) => `${n} karakterlik güçlü şifre — büyük/küçük harf + rakam + temel semboller (yüksek karmaşıklık)`,
      pool: `Karakterler: a-z A-Z 0-9 ${SYM_BASIC}`,
    },
    {
      key: 'max',
      sets: [LOWER, UPPER, DIGITS, SYM_ALL],
      lengths: [8, 12, 16, 20, 24, 32, 48, 64, 128],
      title: (n) => `${n} karakterlik şifre — tüm özel karakterler dahil (maksimum karmaşıklık)`,
      pool: `Karakterler: a-z A-Z 0-9 ${SYM_ALL}`,
    },
    {
      key: 'clear',
      sets: [LOWER_CLEAR, UPPER_CLEAR, DIGITS_CLEAR],
      lengths: [8, 10, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik okunaklı şifre — birbirine benzeyen 0 O 1 l I karakterleri hariç`,
      pool: 'Karakterler: a-z A-Z 2-9 (l, I, O, 0, 1 yok)',
    },
    {
      key: 'url',
      sets: [LOWER, UPPER, DIGITS, URL_UNRESERVED_SYM],
      lengths: [16, 20, 24, 32, 40, 48, 64],
      title: (n) => `${n} karakterlik veritabanı / connection string şifresi — URL'de escape gerektirmeyen karakterler`,
      pool: 'Karakterler: a-z A-Z 0-9 - . _ ~',
    },
  ];

  for (const pg of PASSWORD_GROUPS) {
    const poolSize = new Set(pg.sets.join('')).size;
    const charset = new Set(pg.sets.join(''));
    addGroup(
      'password',
      pg.lengths.map((n) =>
        item(
          `pw-${pg.key}-${n}`,
          pg.title(n),
          `${pg.pool} · havuz: ${poolSize} · ≈${bitsOf(poolSize, n)} bit entropi` +
            (pg.sets.length > 1 ? ' · her karakter türünden en az 1 tane' : ''),
          () => password(n, pg.sets),
          { length: n, charset, requiredSets: pg.sets }
        )
      )
    );
  }

  /* --- Bit uzunluğuna göre rastgele değerler --------------------------- */

  addGroup(
    'encoding',
    [32, 64, 96, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 4096].map((bits) =>
      item(
        `hex-${bits}`,
        `${bits} bit rastgele değer — Hex (onaltılık) formatında`,
        `${bits / 8} bayt · ${bits / 4} karakter · 0-9 a-f (küçük harf)`,
        () => toHex(randomBytes(bits / 8)),
        { length: bits / 4, pattern: /^[0-9a-f]+$/, bytes: bits / 8, decode: 'hex' }
      )
    )
  );

  addGroup(
    'encoding',
    [128, 256, 512].map((bits) =>
      item(
        `hexu-${bits}`,
        `${bits} bit rastgele değer — BÜYÜK HARF Hex formatında`,
        `${bits / 8} bayt · ${bits / 4} karakter · 0-9 A-F (büyük harf)`,
        () => toHex(randomBytes(bits / 8)).toUpperCase(),
        { length: bits / 4, pattern: /^[0-9A-F]+$/ }
      )
    )
  );

  addGroup(
    'encoding',
    [64, 128, 192, 256, 384, 512, 1024, 2048].map((bits) =>
      item(
        `b64-${bits}`,
        `${bits} bit rastgele değer — standart Base64 formatında (padding'li)`,
        `${bits / 8} bayt · ${base64Length(bits / 8)} karakter · A-Z a-z 0-9 + / =`,
        () => toBase64(randomBytes(bits / 8)),
        { length: base64Length(bits / 8), pattern: /^[A-Za-z0-9+/]+=*$/, bytes: bits / 8, decode: 'base64' }
      )
    )
  );

  addGroup(
    'encoding',
    [64, 128, 192, 256, 384, 512, 1024].map((bits) =>
      item(
        `b64url-${bits}`,
        `${bits} bit rastgele değer — URL-safe Base64URL formatında (padding'siz)`,
        `${bits / 8} bayt · ${base64UrlLength(bits / 8)} karakter · A-Z a-z 0-9 - _ · URL ve JWT için güvenli`,
        () => toBase64Url(randomBytes(bits / 8)),
        { length: base64UrlLength(bits / 8), pattern: /^[A-Za-z0-9_-]+$/, bytes: bits / 8, decode: 'base64url' }
      )
    )
  );

  addGroup(
    'encoding',
    [80, 128, 160, 256].map((bits) =>
      item(
        `b32-${bits}`,
        `${bits} bit rastgele değer — Base32 formatında (RFC 4648, padding'siz)`,
        `${bits / 8} bayt · ${base32Length(bits / 8)} karakter · A-Z 2-7 · büyük/küçük harf duyarsız`,
        () => toBase32(randomBytes(bits / 8)),
        { length: base32Length(bits / 8), pattern: /^[A-Z2-7]+$/ }
      )
    )
  );

  addGroup(
    'encoding',
    [64, 128, 192, 256, 384, 512].map((bits) => {
      const len = Math.ceil(bits / Math.log2(62));
      return item(
        `b62-${bits}`,
        `${bits} bit entropili rastgele token — Base62 (sadece harf ve rakam)`,
        `${len} karakter · A-Z a-z 0-9 · özel karakter yok, her yere sorunsuz yapıştırılır`,
        () => randomString(BASE62, len),
        { length: len, pattern: /^[A-Za-z0-9]+$/ }
      );
    })
  );

  /* --- Benzersiz kimlikler (ID) ---------------------------------------- */

  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

  addGroup('id', [
    item(
      'uuid-v4',
      'UUID v4 — rastgele evrensel benzersiz kimlik (RFC 9562, küçük harf)',
      '36 karakter · 122 bit rastgelelik · veritabanı birincil anahtarı, korelasyon ID vb.',
      uuidV4,
      { pattern: UUID_RE }
    ),
    item(
      'uuid-v4-upper',
      'UUID v4 — BÜYÜK HARF formatında',
      '36 karakter · SQL Server uniqueidentifier ve büyük harf bekleyen sistemler için',
      () => uuidV4().toUpperCase(),
      { pattern: /^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/ }
    ),
    item(
      'uuid-v4-compact',
      'UUID v4 — tiresiz kompakt format (32 hex karakter)',
      '32 karakter · tire içermeyen UUID bekleyen sistemler için',
      () => uuidV4().replace(/-/g, ''),
      { pattern: /^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$/ }
    ),
    item(
      'guid',
      'GUID — Microsoft / .NET formatında süslü parantezli {UUID v4}',
      '38 karakter · büyük harf · Visual Studio "Create GUID" ile aynı biçim',
      () => `{${uuidV4().toUpperCase()}}`,
      { pattern: /^\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$/ }
    ),
    item(
      'uuid-v7',
      'UUID v7 — zaman damgalı, sıralanabilir UUID (RFC 9562)',
      '36 karakter · 48 bit milisaniye zaman damgası + 74 bit rastgelelik · indeks dostu birincil anahtar',
      uuidV7,
      { pattern: /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/ }
    ),
    item(
      'uuid-v4-x10',
      '10 adet UUID v4 — her satırda bir tane (toplu üretim)',
      'Seed / test verisi için alt alta 10 UUID',
      () => Array.from({ length: 10 }, uuidV4).join('\n')
    ),
    item(
      'ulid',
      'ULID — sıralanabilir benzersiz kimlik (26 karakter, Crockford Base32)',
      '48 bit milisaniye zaman damgası + 80 bit rastgelelik · sözlük sırası = zaman sırası',
      ulid,
      { pattern: /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/ }
    ),
    item(
      'ksuid',
      'KSUID — K-Sortable Unique ID (27 karakter, Base62)',
      '32 bit saniye zaman damgası + 128 bit rastgelelik · Segment KSUID formatı',
      ksuid,
      { pattern: /^[0-9A-Za-z]{27}$/ }
    ),
    item(
      'nanoid-21',
      'NanoID — URL-dostu benzersiz kimlik (21 karakter)',
      'A-Z a-z 0-9 _ - · 126 bit · UUID v4 ile benzer çakışma olasılığı, daha kısa',
      () => randomString(NANOID, 21),
      { pattern: /^[A-Za-z0-9_-]{21}$/ }
    ),
    item(
      'nanoid-10',
      'Kısa ID — 10 karakterlik NanoID (kısa link, slug, sipariş referansı)',
      'A-Z a-z 0-9 _ - · 60 bit · düşük hacimli kısa kimlikler için',
      () => randomString(NANOID, 10),
      { pattern: /^[A-Za-z0-9_-]{10}$/ }
    ),
    item(
      'objectid',
      'MongoDB ObjectId — 24 hex karakter (12 bayt)',
      '4 bayt saniye zaman damgası + 8 bayt rastgele değer',
      objectId,
      { pattern: /^[0-9a-f]{24}$/ }
    ),
    item(
      'snowflake',
      'Snowflake ID — 64 bit zaman sıralı sayısal kimlik (Twitter/X formatı)',
      '41 bit ms zaman damgası + 10 bit rastgele makine ID + 12 bit sıra numarası · ondalık sayı',
      snowflake,
      { pattern: /^[1-9][0-9]{17,19}$/ }
    ),
  ]);

  /* --- API anahtarları ve oturum token'ları ---------------------------- */

  addGroup('api', [
    item(
      'apikey-32',
      'API anahtarı — 32 karakter Base62 (genel amaçlı)',
      `A-Z a-z 0-9 · ≈${bitsOf(62, 32)} bit · servisler arası kimlik doğrulama`,
      () => randomString(BASE62, 32),
      { length: 32, pattern: /^[A-Za-z0-9]+$/ }
    ),
    item(
      'apikey-64',
      'API anahtarı — 64 karakter Base62 (yüksek güvenlik)',
      `A-Z a-z 0-9 · ≈${bitsOf(62, 64)} bit`,
      () => randomString(BASE62, 64),
      { length: 64, pattern: /^[A-Za-z0-9]+$/ }
    ),
    item(
      'apikey-sk',
      "Prefix'li gizli API anahtarı — sk_ + 48 karakter (secret key formatı)",
      `≈${bitsOf(62, 48)} bit · önek, secret scanning araçlarının sızan anahtarı tanımasını kolaylaştırır`,
      () => 'sk_' + randomString(BASE62, 48),
      { length: 51, pattern: /^sk_[A-Za-z0-9]{48}$/ }
    ),
    item(
      'apikey-pk',
      "Prefix'li public / yayınlanabilir API anahtarı — pk_ + 32 karakter",
      `≈${bitsOf(62, 32)} bit · istemci tarafında kullanılabilen açık anahtar biçimi`,
      () => 'pk_' + randomString(BASE62, 32),
      { length: 35, pattern: /^pk_[A-Za-z0-9]{32}$/ }
    ),
    item(
      'bearer',
      'Bearer access token — 256 bit, Base64URL (Authorization: Bearer başlığı için)',
      '43 karakter · opak (opaque) erişim token\'ı',
      () => toBase64Url(randomBytes(32)),
      { length: 43, pattern: /^[A-Za-z0-9_-]+$/ }
    ),
    item(
      'refresh',
      "Refresh token — 512 bit, Base64URL (uzun ömürlü yenileme token'ı)",
      '86 karakter · veritabanında hash\'lenmiş olarak saklayın',
      () => toBase64Url(randomBytes(64)),
      { length: 86, pattern: /^[A-Za-z0-9_-]+$/ }
    ),
    item(
      'session-id',
      'Oturum (session) kimliği — 128 bit, hex (OWASP önerisi: en az 64 bit)',
      '32 karakter · session cookie değeri olarak',
      () => toHex(randomBytes(16)),
      { length: 32, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'csrf',
      "CSRF / XSRF koruma token'ı — 256 bit, hex",
      '64 karakter · form gizli alanı veya X-CSRF-Token başlığı için',
      () => toHex(randomBytes(32)),
      { length: 64, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'email-token',
      "E-posta doğrulama / şifre sıfırlama / magic link token'ı — 256 bit, URL-safe",
      '43 karakter Base64URL · doğrudan linke eklenebilir',
      () => toBase64Url(randomBytes(32)),
      { length: 43, pattern: /^[A-Za-z0-9_-]+$/ }
    ),
    item(
      'whsec',
      "Webhook imzalama secret'ı — whsec_ + 32 bayt Base64 (Standard Webhooks formatı)",
      'HMAC-SHA256 webhook imzalarını doğrulamak için · 50 karakter',
      () => 'whsec_' + toBase64(randomBytes(32)),
      { length: 50, pattern: /^whsec_[A-Za-z0-9+/]{43}=$/ }
    ),
    item(
      'invite',
      'Davet / referans kodu — 8 karakter, büyük harf + rakam (okunaklı)',
      `Benzer karakterler (0 O 1 I) hariç · ≈${bitsOf(32, 8)} bit`,
      () => randomString(CODE_CLEAR, 8),
      { length: 8, pattern: /^[A-HJ-NP-Z2-9]+$/ }
    ),
    item(
      'basic-auth',
      'HTTP Basic Auth kimlik bilgisi — rastgele kullanıcı adı + şifre + hazır Authorization başlığı',
      'Kullanıcı adı, 24 karakter alfanumerik şifre ve Base64 kodlu başlık',
      basicAuth
    ),
  ]);

  /* --- JWT ve OAuth ---------------------------------------------------- */

  addGroup('auth', [
    item(
      'jwt-hs256',
      "JWT HS256 imzalama secret'ı — 256 bit (32 bayt), Base64",
      '44 karakter · HMAC-SHA256 için RFC 7518\'in önerdiği minimum anahtar uzunluğu',
      () => toBase64(randomBytes(32)),
      { length: 44, bytes: 32, decode: 'base64' }
    ),
    item(
      'jwt-hs384',
      "JWT HS384 imzalama secret'ı — 384 bit (48 bayt), Base64",
      '64 karakter · HMAC-SHA384',
      () => toBase64(randomBytes(48)),
      { length: 64, bytes: 48, decode: 'base64' }
    ),
    item(
      'jwt-hs512',
      "JWT HS512 imzalama secret'ı — 512 bit (64 bayt), Base64",
      '88 karakter · HMAC-SHA512',
      () => toBase64(randomBytes(64)),
      { length: 88, bytes: 64, decode: 'base64' }
    ),
    item(
      'oauth-client',
      'OAuth 2.0 client_id + client_secret çifti',
      'client_id: UUID v4 · client_secret: 256 bit Base64URL (43 karakter)',
      oauthClient
    ),
    item(
      'pkce',
      'OAuth 2.0 PKCE code_verifier + code_challenge (S256, RFC 7636)',
      'verifier: 43 karakter · challenge: SHA-256(verifier) → Base64URL',
      pkce
    ),
    item(
      'oauth-state',
      'OAuth 2.0 state / OpenID Connect nonce parametresi — 256 bit, Base64URL',
      '43 karakter · CSRF ve replay saldırılarına karşı her istekte yeni değer',
      () => toBase64Url(randomBytes(32)),
      { length: 43, pattern: /^[A-Za-z0-9_-]+$/ }
    ),
  ]);

  /* --- Framework / uygulama secret'ları -------------------------------- */

  addGroup('framework', [
    item(
      'laravel',
      'Laravel APP_KEY — base64: önekli 32 bayt anahtar (AES-256-CBC)',
      '.env dosyasına APP_KEY değeri olarak · php artisan key:generate eşdeğeri',
      () => 'base64:' + toBase64(randomBytes(32)),
      { length: 51, pattern: /^base64:[A-Za-z0-9+/]{43}=$/ }
    ),
    item(
      'django',
      'Django SECRET_KEY — 50 karakter (get_random_secret_key alfabesi)',
      'settings.py / .env için · a-z 0-9 !@#$%^&*(-_=+)',
      () => randomString(DJANGO, 50),
      { length: 50, charset: new Set(DJANGO) }
    ),
    item(
      'rails',
      'Ruby on Rails secret_key_base — 128 hex karakter (64 bayt)',
      'bin/rails secret eşdeğeri · credentials.yml.enc / ENV için',
      () => toHex(randomBytes(64)),
      { length: 128, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'symfony',
      'Symfony APP_SECRET — 32 hex karakter (16 bayt)',
      '.env / .env.local dosyası için',
      () => toHex(randomBytes(16)),
      { length: 32, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'phoenix',
      'Phoenix (Elixir) secret_key_base — 64 karakter',
      'mix phx.gen.secret eşdeğeri · config/runtime.exs için',
      () => toBase64(randomBytes(64)).slice(0, 64),
      { length: 64, pattern: /^[A-Za-z0-9+/]+$/ }
    ),
    item(
      'flask',
      'Flask SECRET_KEY — 64 hex karakter (32 bayt)',
      "Python secrets.token_hex(32) eşdeğeri · session cookie imzalama",
      () => toHex(randomBytes(32)),
      { length: 64, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'express',
      "Express.js express-session / cookie-parser secret'ı — 64 bayt, hex",
      '128 karakter · session cookie imzalama',
      () => toHex(randomBytes(64)),
      { length: 128, pattern: /^[0-9a-f]+$/ }
    ),
    item(
      'authjs',
      'Auth.js / NextAuth.js AUTH_SECRET (NEXTAUTH_SECRET) — 32 bayt Base64',
      '44 karakter · openssl rand -base64 32 eşdeğeri',
      () => toBase64(randomBytes(32)),
      { length: 44, bytes: 32, decode: 'base64' }
    ),
    item(
      'fernet',
      'Python cryptography Fernet anahtarı — 32 bayt URL-safe Base64',
      '44 karakter · Fernet.generate_key() eşdeğeri',
      () => toBase64UrlPadded(randomBytes(32)),
      { length: 44, pattern: /^[A-Za-z0-9_-]{43}=$/ }
    ),
    item(
      'wordpress',
      "WordPress wp-config.php güvenlik anahtarları ve salt'ları — 8 satırlık define bloğu",
      'AUTH_KEY … NONCE_SALT · her biri 64 karakter · doğrudan wp-config.php\'ye yapıştırın',
      wordpressSalts
    ),
    item(
      'aspnet-machinekey',
      'ASP.NET machineKey — validationKey (HMACSHA256) + decryptionKey (AES-256) web.config elemanı',
      'web.config içinde <system.web> altına yapıştırın · 512 bit + 256 bit',
      aspNetMachineKey
    ),
  ]);

  /* --- Simetrik kriptografi -------------------------------------------- */

  addGroup('symmetric', [
    item('aes128', 'AES-128 şifreleme anahtarı — 128 bit (16 bayt), hex', '32 karakter', () => toHex(randomBytes(16)), { length: 32, pattern: /^[0-9a-f]+$/ }),
    item('aes192', 'AES-192 şifreleme anahtarı — 192 bit (24 bayt), hex', '48 karakter', () => toHex(randomBytes(24)), { length: 48, pattern: /^[0-9a-f]+$/ }),
    item('aes256', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), hex', '64 karakter', () => toHex(randomBytes(32)), { length: 64, pattern: /^[0-9a-f]+$/ }),
    item('aes256-b64', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), Base64', '44 karakter', () => toBase64(randomBytes(32)), { length: 44, bytes: 32, decode: 'base64' }),
    item(
      'aes256cbc-keyiv',
      'AES-256-CBC anahtar + IV çifti — hex (openssl enc -K / -iv için)',
      'Anahtar: 64 karakter · IV: 32 karakter',
      aesCbcKeyIv
    ),
    item('gcm-nonce', 'AES-GCM nonce / IV — 96 bit (12 bayt), hex', '24 karakter · her şifrelemede yeni nonce kullanın', () => toHex(randomBytes(12)), { length: 24, pattern: /^[0-9a-f]+$/ }),
    item('cbc-iv', 'AES-CBC / AES-CTR başlangıç vektörü (IV) — 128 bit (16 bayt), hex', '32 karakter', () => toHex(randomBytes(16)), { length: 32, pattern: /^[0-9a-f]+$/ }),
    item('chacha-key', 'ChaCha20-Poly1305 anahtarı — 256 bit (32 bayt), hex', '64 karakter', () => toHex(randomBytes(32)), { length: 64, pattern: /^[0-9a-f]+$/ }),
    item('xchacha-nonce', 'XChaCha20-Poly1305 nonce — 192 bit (24 bayt), hex', '48 karakter', () => toHex(randomBytes(24)), { length: 48, pattern: /^[0-9a-f]+$/ }),
    item('hmac256', 'HMAC-SHA256 anahtarı — 256 bit (32 bayt), hex', '64 karakter · mesaj doğrulama / imzalama', () => toHex(randomBytes(32)), { length: 64, pattern: /^[0-9a-f]+$/ }),
    item('hmac512', 'HMAC-SHA512 anahtarı — 512 bit (64 bayt), hex', '128 karakter', () => toHex(randomBytes(64)), { length: 128, pattern: /^[0-9a-f]+$/ }),
    item(
      'salt',
      "Şifre hash'leme salt'ı — 128 bit (16 bayt), Base64 (Argon2 / scrypt / PBKDF2)",
      '24 karakter · her kullanıcı için ayrı salt',
      () => toBase64(randomBytes(16)),
      { length: 24, bytes: 16, decode: 'base64' }
    ),
    item(
      'pepper',
      "Şifre hash'leme pepper'ı — 256 bit (32 bayt), Base64 (uygulama tarafında tutulan gizli anahtar)",
      '44 karakter · veritabanından ayrı saklayın',
      () => toBase64(randomBytes(32)),
      { length: 44, bytes: 32, decode: 'base64' }
    ),
  ]);

  /* --- Asimetrik anahtar çiftleri -------------------------------------- */

  addGroup('asymmetric', [
    item('rsa2048', 'RSA 2048 bit anahtar çifti — PEM (PKCS#8 private + SPKI public)', 'JWT RS256, imzalama, TLS · tarayıcıda WebCrypto ile üretilir', () => pemKeyPair(RSA(2048)), { kind: 'pem-rsa' }),
    item('rsa3072', 'RSA 3072 bit anahtar çifti — PEM (PKCS#8 private + SPKI public)', '128 bit güvenlik seviyesi · üretimi birkaç saniye sürebilir', () => pemKeyPair(RSA(3072)), { kind: 'pem-rsa' }),
    item('rsa4096', 'RSA 4096 bit anahtar çifti — PEM (PKCS#8 private + SPKI public)', 'Yüksek güvenlik · üretimi birkaç saniye sürebilir', () => pemKeyPair(RSA(4096)), { kind: 'pem-rsa' }),
    item('p256', 'ECDSA P-256 (secp256r1) anahtar çifti — PEM', 'JWT ES256, TLS, imzalama', () => pemKeyPair({ name: 'ECDSA', namedCurve: 'P-256' }), { kind: 'pem-ec' }),
    item('p384', 'ECDSA P-384 (secp384r1) anahtar çifti — PEM', 'JWT ES384', () => pemKeyPair({ name: 'ECDSA', namedCurve: 'P-384' }), { kind: 'pem-ec' }),
    item('p521', 'ECDSA P-521 (secp521r1) anahtar çifti — PEM', 'JWT ES512', () => pemKeyPair({ name: 'ECDSA', namedCurve: 'P-521' }), { kind: 'pem-ec' }),
    item('ed25519', 'Ed25519 anahtar çifti — PEM (EdDSA imzalama)', 'JWT EdDSA, modern ve hızlı imzalama', () => pemKeyPair({ name: 'Ed25519' }), { kind: 'pem-ed' }),
    item('x25519', 'X25519 anahtar çifti — PEM (ECDH anahtar değişimi)', 'Diffie-Hellman anahtar anlaşması için', () => pemKeyPair({ name: 'X25519' }, ['deriveBits']), { kind: 'pem-x' }),
    item('jwk-rs256', 'JWK anahtar çifti — RS256 (RSA 2048), JSON Web Key + JWKS formatında', 'kid dahil · private JWK + yayınlanabilir public JWKS', () => jwkKeyPair(RSA(2048), 'RS256'), { kind: 'jwk' }),
    item('jwk-es256', 'JWK anahtar çifti — ES256 (ECDSA P-256), JSON Web Key + JWKS formatında', 'kid dahil · private JWK + yayınlanabilir public JWKS', () => jwkKeyPair({ name: 'ECDSA', namedCurve: 'P-256' }, 'ES256'), { kind: 'jwk' }),
  ]);

  addGroup('asymmetric', [
    item(
      'ssh-ed25519',
      'SSH anahtar çifti — Ed25519 (OpenSSH private key + ssh-ed25519 public key)',
      'Önerilen modern SSH anahtarı · ~/.ssh/id_ed25519 · parolasız (isterseniz ssh-keygen -p ile parola ekleyin)',
      sshEd25519,
      { kind: 'ssh' }
    ),
    item(
      'ssh-rsa3072',
      'SSH anahtar çifti — RSA 3072 bit (OpenSSH private key + ssh-rsa public key)',
      'ssh-keygen varsayılan RSA boyutu · ~/.ssh/id_rsa · parolasız',
      () => sshRsa(3072),
      { kind: 'ssh' }
    ),
    item(
      'ssh-rsa4096',
      'SSH anahtar çifti — RSA 4096 bit (OpenSSH private key + ssh-rsa public key)',
      'Eski sistemlerle uyumlu yüksek güvenlik · ~/.ssh/id_rsa · parolasız',
      () => sshRsa(4096),
      { kind: 'ssh' }
    ),
  ]);

  /* --- 2FA / OTP / kodlar ---------------------------------------------- */

  addGroup('otp', [
    item(
      'totp-secret',
      "TOTP 2FA secret'ı — 160 bit Base32 (Google Authenticator / Authy uyumlu, RFC 6238)",
      '32 karakter · A-Z 2-7',
      () => toBase32(randomBytes(20)),
      { length: 32, pattern: /^[A-Z2-7]+$/ }
    ),
    item(
      'totp-uri',
      'TOTP otpauth:// URI — QR koda dönüştürülmeye hazır 2FA kurulum linki',
      '160 bit secret · SHA1 · 6 hane · 30 saniye',
      totpUri
    ),
    item('otp6', '6 haneli tek kullanımlık doğrulama kodu (OTP / SMS / e-posta kodu)', '000000-999999 arası, baştaki sıfırlar korunur', () => randomString(DIGITS, 6), { length: 6, pattern: /^[0-9]+$/ }),
    item('otp8', '8 haneli tek kullanımlık doğrulama kodu (OTP)', '00000000-99999999 arası', () => randomString(DIGITS, 8), { length: 8, pattern: /^[0-9]+$/ }),
    item(
      'recovery',
      '2FA yedek kurtarma kodları — 10 adet, xxxxx-xxxxx formatında',
      `Her kod ≈${bitsOf(RECOVERY.length, 10)} bit · benzer karakterler hariç · her satırda bir kod`,
      () => Array.from({ length: 10 }, () => grouped(RECOVERY, 2, 5)).join('\n')
    ),
    item(
      'license',
      'Lisans / ürün anahtarı — XXXXX-XXXXX-XXXXX-XXXXX-XXXXX formatında',
      `25 karakter · büyük harf + rakam · benzer karakterler hariç · ≈${bitsOf(32, 25)} bit`,
      () => grouped(CODE_CLEAR, 5, 5),
      { length: 29, pattern: /^([A-HJ-NP-Z2-9]{5}-){4}[A-HJ-NP-Z2-9]{5}$/ }
    ),
  ]);

  /* --- Altyapı / DevOps ------------------------------------------------ */

  addGroup('infra', [
    item(
      'k8s-secret',
      'Kubernetes Secret manifesti — rastgele şifre + Base64 kodlanmış data alanı (YAML)',
      '32 karakter alfanumerik değer · kubectl apply -f ile uygulanmaya hazır',
      k8sSecret
    ),
    item(
      'kubeadm-token',
      'Kubernetes kubeadm bootstrap token — [a-z0-9]{6}.[a-z0-9]{16} formatında',
      'kubeadm join / kubeadm token create için',
      () => `${randomString(LOWER + DIGITS, 6)}.${randomString(LOWER + DIGITS, 16)}`,
      { length: 23, pattern: /^[a-z0-9]{6}\.[a-z0-9]{16}$/ }
    ),
    item(
      'wifi-63',
      'Wi-Fi WPA2 / WPA3 parolası — 63 karakter (izin verilen maksimum uzunluk)',
      `a-z A-Z 0-9 ${SYM_BASIC} · ≈${bitsOf(74, 63)} bit`,
      () => password(63, [LOWER, UPPER, DIGITS, SYM_BASIC]),
      { length: 63 }
    ),
    item(
      'wifi-guest',
      'Wi-Fi misafir ağı parolası — 16 karakter, okunaklı ve kolay yazılır (xxxx-xxxx-xxxx-xxxx)',
      `Küçük harf + rakam, benzer karakterler hariç · ≈${bitsOf(RECOVERY.length, 16)} bit`,
      () => grouped(RECOVERY, 4, 4),
      { length: 19, pattern: /^([a-z2-9]{4}-){3}[a-z2-9]{4}$/ }
    ),
  ]);

  root.SecretGen = {
    GROUPS,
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
      KSUID_EPOCH,
      TWITTER_EPOCH,
      CROCKFORD32,
      BASE62,
    },
  };
})(globalThis);
