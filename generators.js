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
    const manifest =
      'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\ntype: Opaque\n' +
      `data:\n  password: ${b64}`;
    return {
      parts: [
        { label: 'Secret manifesti (YAML)', value: manifest },
        { label: 'Ham (decode edilmiş) değer', value: raw },
      ],
      // Ham değer manifeste yorum olarak bile yazılmasın: panoya yalnızca manifest gider.
      copy: manifest,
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
  /*
   * Her öğe:
   *   id     benzersiz kimlik
   *   short  butonda görünen kısa ad
   *   title  popup başlığı ve erişilebilir ad (uzun açıklama)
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

  const PASSWORD_ROWS = [
    {
      key: 'pin',
      label: 'Sadece rakam',
      sets: [DIGITS],
      cls: '[0-9]',
      lengths: [4, 6, 8, 10, 12, 16],
      short: (n) => `${n} hane`,
      title: (n) => `${n} haneli sayısal şifre / PIN kodu — sadece rakam`,
    },
    {
      key: 'lower',
      label: 'Küçük harf',
      sets: [LOWER],
      cls: '[a-z]',
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik şifre — sadece küçük harf (düşük karmaşıklık)`,
    },
    {
      key: 'mixed',
      label: 'Büyük + küçük',
      sets: [LOWER, UPPER],
      cls: '[A-Za-z]',
      lengths: [8, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik şifre — büyük ve küçük harf karışık`,
    },
    {
      key: 'alnum',
      label: 'Harf + rakam',
      sets: [LOWER, UPPER, DIGITS],
      cls: '[A-Za-z0-9]',
      lengths: [8, 12, 16, 20, 24, 32, 40, 48, 64],
      title: (n) => `${n} karakterlik alfanumerik şifre — büyük/küçük harf + rakam (orta karmaşıklık)`,
    },
    {
      key: 'strong',
      label: '+ temel sembol',
      sets: [LOWER, UPPER, DIGITS, SYM_BASIC],
      cls: '[A-Za-z0-9!@#$%^&*=+_-]',
      lengths: [8, 10, 12, 14, 16, 20, 24, 32, 40, 48, 64, 128],
      title: (n) => `${n} karakterlik güçlü şifre — büyük/küçük harf + rakam + temel semboller (yüksek karmaşıklık)`,
    },
    {
      key: 'max',
      label: '+ tüm semboller',
      sets: [LOWER, UPPER, DIGITS, SYM_ALL],
      cls: '[!-~]',
      lengths: [8, 12, 16, 20, 24, 32, 48, 64, 128],
      title: (n) => `${n} karakterlik şifre — tüm özel karakterler dahil (maksimum karmaşıklık)`,
    },
    {
      key: 'clear',
      label: 'Okunaklı',
      sets: [LOWER_CLEAR, UPPER_CLEAR, DIGITS_CLEAR],
      cls: '[a-km-zA-HJ-NP-Z2-9]',
      lengths: [8, 10, 12, 16, 20, 24, 32],
      title: (n) => `${n} karakterlik okunaklı şifre — birbirine benzeyen 0 O 1 l I karakterleri hariç`,
    },
    {
      key: 'url',
      label: 'URL / DB güvenli',
      sets: [LOWER, UPPER, DIGITS, URL_UNRESERVED_SYM],
      cls: '[A-Za-z0-9._~-]',
      lengths: [16, 20, 24, 32, 40, 48, 64],
      title: (n) => `${n} karakterlik veritabanı / connection string şifresi — URL'de escape gerektirmeyen karakterler`,
    },
  ];

  category(
    'password',
    'Şifreler',
    'İnsanların gireceği hesap şifreleri: kullanıcı, admin paneli, veritabanı kullanıcısı. Satır = karakter türü, buton = uzunluk.',
    PASSWORD_ROWS.map((row) => ({
      label: row.label,
      items: row.lengths.map((n) =>
        item(
          `pw-${row.key}-${n}`,
          row.short ? row.short(n) : `${n} karakter`,
          row.title(n),
          `${row.cls}{${n}}`,
          () => password(n, row.sets),
          { expect: { requiredSets: row.sets } }
        )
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
    'Rastgele değer (bit)',
    'Belirli bit uzunluğunda anahtar / secret istendiğinde. Satır = hedef sistemin beklediği format, buton = bit sayısı.',
    [
      bitRow(
        'Hex',
        [32, 64, 96, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 4096],
        'hex',
        (bits) => `${bits} bit rastgele değer — Hex (onaltılık), küçük harf`,
        (bytes) => `[0-9a-f]{${bytes * 2}}`,
        (bytes) => toHex(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'hex' } })
      ),
      bitRow(
        'HEX (büyük)',
        [128, 256, 512],
        'hexu',
        (bits) => `${bits} bit rastgele değer — BÜYÜK HARF Hex`,
        (bytes) => `[0-9A-F]{${bytes * 2}}`,
        (bytes) => toHex(randomBytes(bytes)).toUpperCase()
      ),
      bitRow(
        'Base64',
        [64, 128, 192, 256, 384, 512, 1024, 2048],
        'b64',
        (bits) => `${bits} bit rastgele değer — standart Base64 (padding'li)`,
        (bytes) => base64Re(bytes),
        (bytes) => toBase64(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'base64' } })
      ),
      bitRow(
        'Base64URL',
        [64, 128, 192, 256, 384, 512, 1024],
        'b64url',
        (bits) => `${bits} bit rastgele değer — URL-safe Base64URL (padding'siz)`,
        (bytes) => `[A-Za-z0-9_-]{${base64UrlLength(bytes)}}`,
        (bytes) => toBase64Url(randomBytes(bytes)),
        (bytes) => ({ expect: { bytes, decode: 'base64url' } })
      ),
      bitRow(
        'Base32',
        [80, 128, 160, 256],
        'b32',
        (bits) => `${bits} bit rastgele değer — Base32 (RFC 4648, padding'siz)`,
        (bytes) => `[A-Z2-7]{${base32Length(bytes)}}`,
        (bytes) => toBase32(randomBytes(bytes))
      ),
      bitRow(
        'Base62',
        [64, 128, 192, 256, 384, 512],
        'b62',
        (bits) => `${bits} bit entropili rastgele token — Base62 (sadece harf ve rakam)`,
        (_, bits) => `[A-Za-z0-9]{${Math.ceil(bits / Math.log2(62))}}`,
        (_, bits) => randomString(BASE62, Math.ceil(bits / Math.log2(62)))
      ),
    ]
  );

  /* --- Benzersiz kimlikler (ID) ---------------------------------------- */

  const UUID4 = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';

  category('id', 'Kimlikler (ID)', "Kayıt, URL, sipariş ID'si · gizli değildir", [
    {
      items: [
        item('uuid-v4', 'UUID v4', 'UUID v4 — rastgele evrensel benzersiz kimlik (RFC 9562, küçük harf)', UUID4, uuidV4),
        item('uuid-v4-upper', 'UUID v4 BÜYÜK', 'UUID v4 — BÜYÜK HARF formatında', UUID4.toUpperCase(), () => uuidV4().toUpperCase()),
        item('uuid-v4-compact', 'UUID tiresiz', 'UUID v4 — tiresiz kompakt format (32 hex karakter)', '[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}', () => uuidV4().replace(/-/g, '')),
        item('guid', '.NET GUID', 'GUID — Microsoft / .NET formatında süslü parantezli {UUID v4}', String.raw`\{` + UUID4.toUpperCase() + String.raw`\}`, () => `{${uuidV4().toUpperCase()}}`),
        item('uuid-v7', 'UUID v7', 'UUID v7 — zaman damgalı, sıralanabilir UUID (RFC 9562)', '[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', uuidV7),
        item('uuid-v4-x10', '10× UUID v4', '10 adet UUID v4 — her satırda bir tane (toplu üretim)', String.raw`([0-9a-f-]{36}\n){9}[0-9a-f-]{36}`, () => Array.from({ length: 10 }, uuidV4).join('\n')),
        item('ulid', 'ULID', 'ULID — sıralanabilir benzersiz kimlik (26 karakter, Crockford Base32)', '[0-7][0-9A-HJKMNP-TV-Z]{25}', ulid),
        item('ksuid', 'KSUID', 'KSUID — K-Sortable Unique ID (27 karakter, Base62)', '[0-9A-Za-z]{27}', ksuid),
        item('nanoid-21', 'NanoID', 'NanoID — URL-dostu benzersiz kimlik (21 karakter)', '[A-Za-z0-9_-]{21}', () => randomString(NANOID, 21)),
        item('nanoid-10', 'Kısa NanoID', 'Kısa ID — 10 karakterlik NanoID (kısa link, slug, sipariş referansı)', '[A-Za-z0-9_-]{10}', () => randomString(NANOID, 10)),
        item('objectid', 'Mongo ObjectId', 'MongoDB ObjectId — 24 hex karakter (4 bayt zaman damgası + 8 bayt rastgele)', '[0-9a-f]{24}', objectId),
        item('snowflake', 'Snowflake', 'Snowflake ID — 64 bit zaman sıralı sayısal kimlik (Twitter/X formatı)', '[1-9][0-9]{17,18}', snowflake),
      ],
    },
  ]);

  /* --- API anahtarları ve oturum token'ları ---------------------------- */

  category('api', 'API & oturum', 'Servis erişimi, oturum, e-posta linki', [
    {
      items: [
        item('apikey-32', 'API key 32', 'API anahtarı — 32 karakter Base62 (genel amaçlı)', '[A-Za-z0-9]{32}', () => randomString(BASE62, 32)),
        item('apikey-64', 'API key 64', 'API anahtarı — 64 karakter Base62 (yüksek güvenlik)', '[A-Za-z0-9]{64}', () => randomString(BASE62, 64)),
        item('apikey-sk', 'sk_ secret', "Prefix'li gizli API anahtarı — sk_ + 48 karakter (secret key formatı)", 'sk_[A-Za-z0-9]{48}', () => 'sk_' + randomString(BASE62, 48)),
        item('apikey-pk', 'pk_ public', "Prefix'li public / yayınlanabilir API anahtarı — pk_ + 32 karakter", 'pk_[A-Za-z0-9]{32}', () => 'pk_' + randomString(BASE62, 32)),
        item('bearer', 'Access token', 'Bearer access token — 256 bit, Base64URL (Authorization: Bearer başlığı için)', '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
        item('refresh', 'Refresh token', "Refresh token — 512 bit, Base64URL (uzun ömürlü yenileme token'ı)", '[A-Za-z0-9_-]{86}', () => toBase64Url(randomBytes(64))),
        item('session-id', 'Session ID', 'Oturum (session) kimliği — 128 bit, hex (OWASP önerisi: en az 64 bit)', '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('csrf', 'CSRF token', "CSRF / XSRF koruma token'ı — 256 bit, hex", '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('email-token', 'E-posta / reset', "E-posta doğrulama / şifre sıfırlama / magic link token'ı — 256 bit, URL-safe", '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
        item('whsec', 'Webhook secret', "Webhook imzalama secret'ı — whsec_ + 32 bayt Base64 (Standard Webhooks formatı)", 'whsec_[A-Za-z0-9+/]{43}=', () => 'whsec_' + toBase64(randomBytes(32))),
        item('basic-auth', 'Basic Auth', 'HTTP Basic Auth — rastgele kullanıcı adı + şifre + hazır Authorization başlığı', String.raw`user_[a-z0-9]{8}:[A-Za-z0-9]{24}\nAuthorization: Basic [A-Za-z0-9+/]+={0,2}`, basicAuth),
      ],
    },
  ]);

  /* --- JWT ve OAuth ---------------------------------------------------- */

  category('auth', 'JWT & OAuth', 'Token imzalama, OAuth akışları', [
    {
      items: [
        item('jwt-hs256', 'JWT HS256', "JWT HS256 imzalama secret'ı — 256 bit (32 bayt), Base64", base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('jwt-hs384', 'JWT HS384', "JWT HS384 imzalama secret'ı — 384 bit (48 bayt), Base64", base64Re(48), () => toBase64(randomBytes(48)), { expect: { bytes: 48, decode: 'base64' } }),
        item('jwt-hs512', 'JWT HS512', "JWT HS512 imzalama secret'ı — 512 bit (64 bayt), Base64", base64Re(64), () => toBase64(randomBytes(64)), { expect: { bytes: 64, decode: 'base64' } }),
        item('oauth-client', 'OAuth client', 'OAuth 2.0 client_id + client_secret çifti', String.raw`client_id=[0-9a-f-]{36}\nclient_secret=[A-Za-z0-9_-]{43}`, oauthClient),
        item('pkce', 'PKCE', 'OAuth 2.0 PKCE code_verifier + code_challenge (S256, RFC 7636)', String.raw`code_verifier=[A-Za-z0-9_-]{43}\ncode_challenge=[A-Za-z0-9_-]{43}\ncode_challenge_method=S256`, pkce, { ex: 'code_verifier=… code_challenge=…' }),
        item('oauth-state', 'state / nonce', 'OAuth 2.0 state / OpenID Connect nonce parametresi — 256 bit, Base64URL', '[A-Za-z0-9_-]{43}', () => toBase64Url(randomBytes(32))),
      ],
    },
  ]);

  /* --- Uygulama / framework / altyapı config secret'ları --------------- */

  const WP_CLASS = String.raw`[A-Za-z0-9!@#$%^&*()_ \[\]{}<>~\`+=,.;:/?|-]`;
  const WP_LINE = String.raw`define\( '[A-Z_]+', +'${WP_CLASS}{64}' \);`;

  category('config', 'Uygulama config', "Framework .env ve k8s secret'ları", [
    {
      items: [
        item('laravel', 'Laravel APP_KEY', 'Laravel APP_KEY — base64: önekli 32 bayt anahtar (php artisan key:generate eşdeğeri)', 'base64:[A-Za-z0-9+/]{43}=', () => 'base64:' + toBase64(randomBytes(32))),
        item('django', 'Django SECRET_KEY', 'Django SECRET_KEY — 50 karakter (get_random_secret_key alfabesi)', '[a-z0-9!@#$%^&*(=+)_-]{50}', () => randomString(DJANGO, 50)),
        item('rails', 'Rails secret_key_base', 'Ruby on Rails secret_key_base — 128 hex karakter (bin/rails secret eşdeğeri)', '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('symfony', 'Symfony APP_SECRET', 'Symfony APP_SECRET — 32 hex karakter (16 bayt)', '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('phoenix', 'Phoenix secret', 'Phoenix (Elixir) secret_key_base — 64 karakter (mix phx.gen.secret eşdeğeri)', '[A-Za-z0-9+/]{64}', () => toBase64(randomBytes(64)).slice(0, 64)),
        item('flask', 'Flask SECRET_KEY', 'Flask SECRET_KEY — 64 hex karakter (secrets.token_hex(32) eşdeğeri)', '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('express', 'Express session', "Express.js express-session / cookie-parser secret'ı — 64 bayt, hex", '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('authjs', 'Auth.js SECRET', 'Auth.js / NextAuth.js AUTH_SECRET — 32 bayt Base64 (openssl rand -base64 32 eşdeğeri)', base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('fernet', 'Fernet key', 'Python cryptography Fernet anahtarı — 32 bayt URL-safe Base64 (Fernet.generate_key() eşdeğeri)', '[A-Za-z0-9_-]{43}=', () => toBase64UrlPadded(randomBytes(32))),
        item('wordpress', 'WordPress salts', "WordPress wp-config.php güvenlik anahtarları ve salt'ları — 8 satırlık define bloğu", String.raw`(${WP_LINE}\n){7}${WP_LINE}`, wordpressSalts),
        item('aspnet-machinekey', 'ASP.NET machineKey', 'ASP.NET machineKey — validationKey (HMACSHA256) + decryptionKey (AES-256) web.config elemanı', String.raw`<machineKey validationKey="[0-9A-F]{128}"\n +decryptionKey="[0-9A-F]{64}"\n +validation="HMACSHA256" decryption="AES" />`, aspNetMachineKey),
        item('k8s-secret', 'K8s Secret', 'Kubernetes Secret manifesti — rastgele şifre + Base64 kodlanmış data alanı (YAML)', String.raw`apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\ntype: Opaque\ndata:\n  password: [A-Za-z0-9+/]{43}=`, k8sSecret),
        item('kubeadm-token', 'kubeadm token', 'Kubernetes kubeadm bootstrap token — [a-z0-9]{6}.[a-z0-9]{16} formatında', String.raw`[a-z0-9]{6}\.[a-z0-9]{16}`, () => `${randomString(LOWER + DIGITS, 6)}.${randomString(LOWER + DIGITS, 16)}`),
      ],
    },
  ]);

  /* --- Simetrik kriptografi -------------------------------------------- */

  category('crypto', 'Şifreleme anahtarı', 'Veri şifreleme (AES) ve imza (HMAC)', [
    {
      items: [
        item('aes128', 'AES-128', 'AES-128 şifreleme anahtarı — 128 bit (16 bayt), hex', '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('aes192', 'AES-192', 'AES-192 şifreleme anahtarı — 192 bit (24 bayt), hex', '[0-9a-f]{48}', () => toHex(randomBytes(24))),
        item('aes256', 'AES-256', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), hex', '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('aes256-b64', 'AES-256 Base64', 'AES-256 şifreleme anahtarı — 256 bit (32 bayt), Base64', base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
        item('aes256cbc-keyiv', 'AES-CBC key + IV', 'AES-256-CBC anahtar + IV çifti — hex (openssl enc -K / -iv için)', String.raw`key=[0-9a-f]{64}\niv=[0-9a-f]{32}`, aesCbcKeyIv),
        item('gcm-nonce', 'GCM nonce', 'AES-GCM nonce / IV — 96 bit (12 bayt), hex · her şifrelemede yeni nonce kullanın', '[0-9a-f]{24}', () => toHex(randomBytes(12))),
        item('cbc-iv', 'CBC / CTR IV', 'AES-CBC / AES-CTR başlangıç vektörü (IV) — 128 bit (16 bayt), hex', '[0-9a-f]{32}', () => toHex(randomBytes(16))),
        item('chacha-key', 'ChaCha20 key', 'ChaCha20-Poly1305 anahtarı — 256 bit (32 bayt), hex', '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('xchacha-nonce', 'XChaCha nonce', 'XChaCha20-Poly1305 nonce — 192 bit (24 bayt), hex', '[0-9a-f]{48}', () => toHex(randomBytes(24))),
        item('hmac256', 'HMAC-SHA256', 'HMAC-SHA256 anahtarı — 256 bit (32 bayt), hex', '[0-9a-f]{64}', () => toHex(randomBytes(32))),
        item('hmac512', 'HMAC-SHA512', 'HMAC-SHA512 anahtarı — 512 bit (64 bayt), hex', '[0-9a-f]{128}', () => toHex(randomBytes(64))),
        item('salt', 'Salt', "Şifre hash'leme salt'ı — 128 bit (16 bayt), Base64 (Argon2 / scrypt / PBKDF2)", base64Re(16), () => toBase64(randomBytes(16)), { expect: { bytes: 16, decode: 'base64' } }),
        item('pepper', 'Pepper', "Şifre hash'leme pepper'ı — 256 bit (32 bayt), Base64 (veritabanından ayrı saklanan gizli anahtar)", base64Re(32), () => toBase64(randomBytes(32)), { expect: { bytes: 32, decode: 'base64' } }),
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

  category('keypair', 'Anahtar çifti', 'İmza, TLS, JWT RS/ES, SSH erişimi', [
    {
      items: [
        item('rsa2048', 'RSA 2048', 'RSA 2048 bit anahtar çifti — PEM (PKCS#8 private + SPKI public) · JWT RS256, TLS', PEM_PAIR_RE, () => pemKeyPair(RSA(2048)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('rsa3072', 'RSA 3072', 'RSA 3072 bit anahtar çifti — PEM (PKCS#8 private + SPKI public)', PEM_PAIR_RE, () => pemKeyPair(RSA(3072)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('rsa4096', 'RSA 4096', 'RSA 4096 bit anahtar çifti — PEM (PKCS#8 private + SPKI public)', PEM_PAIR_RE, () => pemKeyPair(RSA(4096)), { ex: PEM_EX, expect: { kind: 'pem-rsa' } }),
        item('p256', 'ECDSA P-256', 'ECDSA P-256 (secp256r1) anahtar çifti — PEM · JWT ES256, TLS', PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-256')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('p384', 'ECDSA P-384', 'ECDSA P-384 (secp384r1) anahtar çifti — PEM · JWT ES384', PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-384')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('p521', 'ECDSA P-521', 'ECDSA P-521 (secp521r1) anahtar çifti — PEM · JWT ES512', PEM_PAIR_RE, () => pemKeyPair(ECDSA('P-521')), { ex: PEM_EX, expect: { kind: 'pem-ec' } }),
        item('ed25519', 'Ed25519', 'Ed25519 anahtar çifti — PEM (EdDSA imzalama)', PEM_PAIR_RE, () => pemKeyPair({ name: 'Ed25519' }), { ex: PEM_EX, expect: { kind: 'pem-ed' } }),
        item('x25519', 'X25519', 'X25519 anahtar çifti — PEM (ECDH anahtar değişimi)', PEM_PAIR_RE, () => pemKeyPair({ name: 'X25519' }, ['deriveBits']), { ex: PEM_EX, expect: { kind: 'pem-x' } }),
        item('jwk-rs256', 'JWK RS256', 'JWK anahtar çifti — RS256 (RSA 2048), private JWK + public JWKS', JWK_RE, () => jwkKeyPair(RSA(2048), 'RS256'), { ex: '{ "kid": "…", "kty": "RSA", … }', expect: { kind: 'jwk' } }),
        item('jwk-es256', 'JWK ES256', 'JWK anahtar çifti — ES256 (ECDSA P-256), private JWK + public JWKS', JWK_RE, () => jwkKeyPair(ECDSA('P-256'), 'ES256'), { ex: '{ "kid": "…", "kty": "EC", … }', expect: { kind: 'jwk' } }),
        item('ssh-ed25519', 'SSH Ed25519', 'SSH anahtar çifti — Ed25519 (OpenSSH private key + ssh-ed25519 public key, parolasız)', SSH_RE('ssh-ed25519', 'AAAAC3NzaC1lZDI1NTE5'), sshEd25519, { ex: SSH_EX, expect: { kind: 'ssh' } }),
        item('ssh-rsa3072', 'SSH RSA 3072', 'SSH anahtar çifti — RSA 3072 bit (OpenSSH private key + ssh-rsa public key, parolasız)', SSH_RE('ssh-rsa', 'AAAAB3NzaC1yc2E'), () => sshRsa(3072), { ex: SSH_EX, expect: { kind: 'ssh' } }),
        item('ssh-rsa4096', 'SSH RSA 4096', 'SSH anahtar çifti — RSA 4096 bit (OpenSSH private key + ssh-rsa public key, parolasız)', SSH_RE('ssh-rsa', 'AAAAB3NzaC1yc2E'), () => sshRsa(4096), { ex: SSH_EX, expect: { kind: 'ssh' } }),
      ],
    },
  ]);

  /* --- Kodlar: 2FA, kurtarma, lisans, davet, Wi-Fi --------------------- */

  const RC = '[a-hjkmnp-z2-9]';
  const LC = '[A-HJ-NP-Z2-9]';

  category('codes', 'Kodlar', '2FA, kurtarma, lisans, davet, Wi-Fi', [
    {
      items: [
        item('totp-secret', 'TOTP secret', "TOTP 2FA secret'ı — 160 bit Base32 (Google Authenticator / Authy uyumlu, RFC 6238)", '[A-Z2-7]{32}', () => toBase32(randomBytes(20))),
        item('totp-uri', 'TOTP URI', 'TOTP otpauth:// URI — QR koda dönüştürülmeye hazır 2FA kurulum linki', String.raw`otpauth://totp/[^?]+\?secret=[A-Z2-7]{32}&issuer=[^&]+&algorithm=SHA1&digits=6&period=30`, totpUri),
        item('otp6', 'OTP 6 hane', '6 haneli tek kullanımlık doğrulama kodu (OTP / SMS / e-posta kodu)', '[0-9]{6}', () => randomString(DIGITS, 6)),
        item('otp8', 'OTP 8 hane', '8 haneli tek kullanımlık doğrulama kodu (OTP)', '[0-9]{8}', () => randomString(DIGITS, 8)),
        item('recovery', 'Kurtarma kodları', '2FA yedek kurtarma kodları — 10 adet, xxxxx-xxxxx formatında', `(${RC}{5}-${RC}{5}\\n){9}${RC}{5}-${RC}{5}`, () => Array.from({ length: 10 }, () => grouped(RECOVERY, 2, 5)).join('\n')),
        item('license', 'Lisans anahtarı', 'Lisans / ürün anahtarı — XXXXX-XXXXX-XXXXX-XXXXX-XXXXX formatında', `(${LC}{5}-){4}${LC}{5}`, () => grouped(CODE_CLEAR, 5, 5)),
        item('invite', 'Davet kodu', 'Davet / referans kodu — 8 karakter, büyük harf + rakam (benzer karakterler hariç)', `${LC}{8}`, () => randomString(CODE_CLEAR, 8)),
        item('wifi-63', 'Wi-Fi 63', 'Wi-Fi WPA2 / WPA3 parolası — 63 karakter (izin verilen maksimum uzunluk)', '[A-Za-z0-9!@#$%^&*=+_-]{63}', () => password(63, [LOWER, UPPER, DIGITS, SYM_BASIC]), { expect: { requiredSets: [LOWER, UPPER, DIGITS, SYM_BASIC] } }),
        item('wifi-guest', 'Wi-Fi misafir', 'Wi-Fi misafir ağı parolası — 16 karakter, okunaklı ve kolay yazılır (xxxx-xxxx-xxxx-xxxx)', `(${RC}{4}-){3}${RC}{4}`, () => grouped(RECOVERY, 4, 4)),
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
      KSUID_EPOCH,
      TWITTER_EPOCH,
      CROCKFORD32,
      BASE62,
    },
  };
})(globalThis);
