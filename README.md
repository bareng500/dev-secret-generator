# Şifre & Token Üretici

Yazılım geliştirmede kullanılan şifre, token, anahtar ve kimlik türlerini **tek tıkla** üreten statik web sayfası.

**Canlı:** https://bareng500.github.io/dev-secret-generator/

- 193 buton, ihtiyaca göre 10 kategoride. Soldaki sütun her kategorinin ne için kullanıldığını söyler
  (ör. *Şifreler — insanların gireceği hesap şifreleri*, *Kimlikler — kayıt / URL ID'si, gizli değildir*).
- Şifrelerde satır = karakter türü, buton = uzunluk; rastgele değerlerde satır = format (Hex, Base64…), buton = bit sayısı.
- Her buton: kısa ad + örnek çıktı + çıktının tamamını tarif eden regex. Testler her regex'in gerçek çıktıyla eşleştiğini doğrular.
- Arayüz **İngilizce (varsayılan) ve Türkçe**. Dil, sol üstteki iki küçük bayrakla değiştirilir ve tarayıcıda hatırlanır.
  Bayraklar yalnızca ilk kategori başlığının üstünde durur; hiçbir sütunu veya butonu kaydırmaz.
- Geniş ekranda tüm butonlar **tek ekrana sığar, kaydırma yok**: yazı boyutu pencere yüksekliğine göre otomatik ayarlanır.
  Dar ekranda (telefon) sayfa tek sütuna geçer ve kaydırılır.
- Fare bir butonun üzerine gelince buton genişler, aynı satırdaki diğerleri daralarak yer açar; butonlar hiçbir durumda üst üste binmez.
- Butona tıklayınca popup açılıyor, üretilen değer gösteriliyor ve **otomatik olarak panoya kopyalanıyor**.
- Popup'ta: **Yeniden üret**, **Tümünü kopyala**, çok parçalı çıktılarda (anahtar çiftleri vb.) her parça için ayrı **Kopyala** butonu.
  Kapatmak için **Kapat**, `Esc` veya arka plana tıklama yeterli; kapanınca değer sayfadan silinir.

## Güvenlik

- Tüm rastgelelik tarayıcının **Web Crypto API**'sinden gelir (`crypto.getRandomValues`, `crypto.subtle`). `Math.random` kullanılmaz.
- Karakter seçimi reddetme örneklemesi (rejection sampling) ile yapılır; modulo sapması yoktur.
- Çok türlü şifrelerde her karakter türünden en az bir karakter garanti edilir (koşulu sağlamayan aday atılıp yeniden üretilir).
- Hiçbir değer ağa gönderilmez veya saklanmaz. Sayfanın Content-Security-Policy'si `connect-src 'none'` içerir: sayfa hiçbir sunucuya istek atamaz.
- Harici kütüphane, CDN veya build adımı yok: `index.html`, `styles.css`, `generators.js`, `app.js`.

## Neler üretiliyor? (193 buton)

| Kategori | Butonlar |
|---|---|
| **Şifreler** (her uzunluk × karmaşıklık ayrı buton) | Sadece rakam / PIN (4–16) · sadece küçük harf (8–32) · büyük+küçük harf (8–32) · alfanumerik (8–64) · harf+rakam+temel sembol (8–128) · tüm özel karakterler (8–128) · okunaklı, benzer karakterler hariç (8–32) · veritabanı / connection string güvenli (16–64) |
| **Bit uzunluğuna göre rastgele değer** | Hex: 32, 64, 96, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 4096 bit · BÜYÜK HARF Hex: 128, 256, 512 · Base64: 64–2048 bit · Base64URL: 64–1024 bit · Base32: 80, 128, 160, 256 bit · Base62: 64–512 bit |
| **Ulusal kimlik numaraları** (test verisi) | TR T.C. Kimlik No · US SSN · UK NINO · DE Steuer-IdNr · FR NIR · ES DNI · IT Codice Fiscale · NL BSN · PL PESEL · BR CPF · CN Yerleşik kimlik no · IN Aadhaar · CA SIN — her biri o ülkenin format ve kontrol hanesi kuralına uyan **rastgele** değer |
| **Kimlikler (ID)** | UUID v4 (küçük, BÜYÜK, tiresiz) · .NET GUID `{…}` · UUID v7 · 10'lu UUID listesi · ULID · KSUID · NanoID (21 ve 10) · MongoDB ObjectId · Snowflake ID |
| **API & oturum** | API anahtarı (32/64) · `sk_` / `pk_` önekli anahtar · Bearer access token · refresh token · session ID · CSRF token · e-posta doğrulama / şifre sıfırlama token'ı · webhook secret (`whsec_`) · davet kodu · HTTP Basic Auth |
| **JWT & OAuth** | HS256 / HS384 / HS512 secret · OAuth client_id + client_secret · PKCE code_verifier + code_challenge (S256) · state / nonce |
| **Framework secret'ları** | Laravel APP_KEY · Django SECRET_KEY · Rails secret_key_base · Symfony APP_SECRET · Phoenix secret_key_base · Flask SECRET_KEY · Express session secret · Auth.js AUTH_SECRET · Fernet anahtarı · WordPress salt bloğu · ASP.NET machineKey |
| **Simetrik kriptografi** | AES-128/192/256 anahtarı · AES-256-CBC anahtar+IV · AES-GCM nonce · CBC/CTR IV · ChaCha20 anahtarı · XChaCha20 nonce · HMAC-SHA256/512 anahtarı · salt · pepper |
| **Asimetrik anahtarlar** | RSA 2048/3072/4096 PEM · ECDSA P-256/P-384/P-521 PEM · Ed25519 PEM · X25519 PEM · JWK + JWKS (RS256, ES256) |
| **SSH** | Ed25519, RSA 3072, RSA 4096: OpenSSH private key + public key satırı |
| **2FA / kodlar** | TOTP secret (Base32) · otpauth:// URI · 6 ve 8 haneli OTP · 10 adet kurtarma kodu · lisans anahtarı |
| **Altyapı** | Kubernetes Secret manifesti · kubeadm bootstrap token · Wi-Fi WPA2/WPA3 parolası (63 karakter ve okunaklı misafir parolası) |

## Ulusal kimlik numaraları hakkında

Bu satırdaki değerler formu ve checksum doğrulamasını test etmek içindir. Rastgele üretilir; gerçek bir kişiye ait olup olmadıkları
kontrol edilmez ve edilemez. Format ve kontrol hanesi doğru olduğu için doğrulamadan geçerler, ama resmi kayıtlarda bir karşılıkları
yoktur. Gerçek kişilerin kimlik numaralarını test verisi olarak kullanmayın.

## Çalıştırma

`index.html` dosyasını tarayıcıda açmak yeterli. İsterseniz yerel sunucuyla da çalıştırabilirsiniz:

```bash
node tools/serve.mjs 8080   # http://localhost:8080
```

Anahtar çifti, SSH ve PKCE butonları `crypto.subtle` gerektirir. Bu API HTTPS, `localhost` ve yerel dosyada (`file://`) çalışır; düz HTTP üzerinden yayınlarsanız bu butonlar hata verir.

## Test

```bash
node tests/verify.mjs
```

Her üreticiyi çalıştırır; uzunluk, karakter kümesi, zorunlu karakter türleri, çözülmüş bayt sayısı, zaman damgaları, PKCE özeti ve Base32 test vektörlerini kontrol eder.
Ulusal kimlik numaralarını bağımsız yazılmış doğrulayıcılarla kontrol eder; kontrol hanesi değiştirilmiş değerin reddedildiğini de sınar.
Tüm metinlerin İngilizce ve Türkçe karşılığı olduğunu doğrular.
`openssl` ve `ssh-keygen` PATH'teyse PEM anahtarlarını `openssl pkey` ile, OpenSSH anahtarlarını `ssh-keygen -y` ile de doğrular.
