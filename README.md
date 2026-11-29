# NOVA Messenger — iOS / Android MVP

NOVA; telefon numarası ve e-posta olmadan, kullanıcı adı ve parola ile çalışan bir mesajlaşma MVP'sidir. Mobil istemci Expo / React Native, sunucu Node.js / Express / WebSocket ve PostgreSQL kullanır.


## Güncel depo ve güvenlik durumu (2026-11-29)

Bu depoda iki istemci yolu bulunur: kökteki `index.html` Railway servisinin sunduğu tarayıcı arayüzüdür; `mobile/index.tsx` ise Expo / React Native istemci kodudur. Kök `package.json` ve `server.js` sunucu çalışma alanıdır. Bu nedenle kök sunucu paketini kurmak tek başına iOS/Android uygulaması derlemez. Mobil istemci için ayrıca Expo yapılandırması ve mobil bağımlılıkları gerekir.

**Üretim ve geliştirme ayrımı:** `feature/whatsapp-parity` temel geliştirme dalıdır. Cihaz bazlı web medya geliştirmesi `feature/media-e2ee-foundation` dalında PR #3 üzerinden incelenir. PR #2 veya PR #3'ün testlerinin başarılı olması, değişikliklerin üretime alındığı anlamına gelmez. Canlı Railway sürümü ayrı bir dağıtımdır; PR birleştirilmeden ve dağıtım yapılmadan canlı sistemin özellikleri değişmez.

**Tarayıcı anahtar kasası:** Web istemcisi hesap özel anahtarını IndexedDB içinde, dışa aktarılamayan Web Crypto AES-GCM anahtarıyla şifrelenmiş biçimde saklar. Bu, özel anahtarın doğrudan `localStorage` içinde düz metin tutulmasına göre daha iyi bir yerel saklama katmanıdır; ancak işletim sistemi güvenli donanım kasası (Secure Enclave / Android Keystore) garantisi değildir. Aynı sayfada çalışan kötü amaçlı JavaScript/XSS, uygulamanın anahtarı kullanmasını sağlayabilir. Web oturum belirteci ayrıca `localStorage` içinde tutulur.

**Çoklu cihazın mevcut kriptografik sınırı:** Cihaz oturumları ayrı ayrı listelenip iptal edilebilir ve eşleştirme sırasında hesap özel anahtarı yeni cihaza hedef cihazın açık anahtarına şifrelenerek aktarılır. Buna rağmen mesajlaşma kimliği cihaz başına ayrıştırılmış değildir: cihazlar aynı hesap özel anahtarını kullanır. Dolayısıyla bu uygulama, cihaz başına bağımsız kimlik anahtarı veya cihaz bazlı mesaj şifreleme zarfı sunduğunu iddia etmez.

**Mesajlaşma protokolünün sınırı:** Bire bir ve grup şifrelemesinde libsodium sealed-box / secretbox yapı taşları kullanılır. Bu, Signal Protocol veya MLS uygulaması değildir; Double Ratchet, cihazlar arası anahtar doğrulama, ileriye dönük gizlilik (forward secrecy) ve bağımsız kriptografik denetim iddiası yoktur. Kullanıcıların uç cihazları ele geçirilirse cihazda açılabilen içerik de risk altındadır.

**Son doğrulama:** 2026-11-29 tarihinde `feature/whatsapp-parity` dalındaki `35543f0` commit'i için iki GitHub Actions çalışması, önceki sunucu düzeltmesi `b7128a8` için de iki çalışma başarılı tamamlandı. Bu sonuç CI testlerinin başarılı olduğunu gösterir; gerçek iOS/Android cihaz testi, harici güvenlik denetimi veya üretim dağıtımı anlamına gelmez.

## Bu pakette bulunanlar

- Kullanıcı adı ve parola ile hesap oluşturma / giriş
- Argon2id parola özeti
- Rastgele kurtarma anahtarıyla hesap ve şifreleme anahtarı kurtarma
- Mesaj içeriğinin istemcide libsodium sealed-box ile şifrelenmesi
- WebSocket ile çevrimiçi mesaj bildirimi
- Çevrimdışı mesajların PostgreSQL'de bekletilmesi ve teslim onayı sonrası silinmesi
- Sohbet geçmişinin cihazda şifreli saklanması
- Mobil istemcide oturum ve özel anahtarın Expo SecureStore üzerinden saklanması; web istemcisinde IndexedDB + Web Crypto tabanlı yerel anahtar kasası
- Kullanıcı profili paylaşım bağlantısı ve `nova://` deep link desteği

## 1. Sunucuyu Railway'e kurma

1. ZIP'i açıp içindeki `nova_work` klasörünün içeriğini GitHub deposuna yükleyin.
2. Railway'de bu depodan bir servis oluşturun.
3. Servisin **Root Directory** alanını `/server` olarak ayarlayın.
4. Aynı Railway projesine PostgreSQL veritabanı ekleyin.
5. API servisinin `DATABASE_URL` değişkenini Railway PostgreSQL servisinin `DATABASE_URL` referansına bağlayın.
6. `PGSSL=enable` ve `NODE_ENV=production` değişkenlerini ekleyin.
7. Deploy tamamlandığında `https://SUNUCU-ADRESI/api/health` adresini açın. `ok: true` ve `database: connected` görülmelidir.

Sunucu değişkenleri için `server/.env.example` dosyasını referans alın. Uygulama açılışta tabloları otomatik oluşturur.

## 2. Mobil uygulama yapılandırması

`mobile/.env.example` dosyasını `.env` adıyla kopyalayın ve iki değişkeni gerçek Railway adresiyle doldurun:

- `EXPO_PUBLIC_API_URL`: `/api` eklenmemiş sunucu adresi; ör. `https://nova-api.up.railway.app`
- `EXPO_PUBLIC_APP_LINK_BASE`: profil bağlantılarının kullanılacağı aynı HTTPS adresi

Ardından `mobile` klasöründe:

```bash
npm install
npx expo start
```

Expo Go ile geliştirme testi yapılabilir. iOS ve Android mağaza sürümleri için EAS Build, Apple/Google geliştirici hesapları, imzalama ve mağaza kayıtları ayrıca gerekir.

## 3. İlk kullanım

1. Uygulamayı açıp kullanıcı adı ve en az 12 karakterli parola ile hesap oluşturun.
2. Ekranda bir kez gösterilen kurtarma anahtarını güvenli ve çevrimdışı bir yerde saklayın. Bu anahtar olmadan yeni cihazda özel şifreleme anahtarı kurtarılamaz.
3. İkinci bir kullanıcı hesabı oluşturun.
4. Kullanıcı adını aratıp sohbet açın ve iki yönde mesaj gönderin.
5. Alıcı çevrimdışıyken mesaj gönderip tekrar çevrimiçi olduğunda teslim edildiğini kontrol edin.

## Önemli sınırlar

- Sohbet geçmişi bu MVP'de yalnızca cihazda saklanır; cihazlar arasında geçmiş senkronizasyonu yoktur.
- Push bildirimleri, sesli/görüntülü arama, dosya gönderimi, çoklu cihaz, engelleme/şikâyet ve otomatik anahtar rotasyonu dahil değildir.
- HTTPS profil bağlantısı web sayfası açar ve uygulamaya geçiş bağlantısı sunar. iOS Universal Links / Android App Links otomatik açılışı için alan adı doğrulaması ve mağaza imzalı uygulama yapılandırması gerekir.
- Şifreleme akışı bağımsız kriptografik denetimden geçmemiştir. Bu nedenle bu paket, hassas/kurumsal iletişim için güvenlik denetimi tamamlanmış bir ürün olarak değerlendirilmemelidir.

## Test durumu

Kaynak paketin ZIP bütünlüğü ve sunucu JavaScript sözdizimi kontrol edilmiştir. Bu çalışma ortamında npm paket indirmeleri zaman aşımına uğradığından Expo bağımlılıkları kurulup iOS/Android derlemesi alınamamış; PostgreSQL'e bağlanılarak gerçek iki hesaplı mesajlaşma testi yapılamamıştır. Bu testler tamamlanmadan uygulamanın üretimde çalıştığı veya mağazaya hazır olduğu iddia edilmez.


## Grup sohbeti API'si (geliştirme dalı)

Grup mesajlarının düz metni sunucuya gönderilmez. İstemci, mesajı her aktif üyenin kayıtlı açık anahtarıyla ayrı ayrı libsodium sealed-box kullanarak şifreler; sunucu yalnızca alıcı başına şifreli zarfı saklar.

- `POST /api/groups` — `{ "name": "Ekip", "members": ["kullanici1"] }` ile grup oluşturur; oluşturan kişi yönetici olur.
- `GET /api/groups` — kullanıcının üye olduğu grupları listeler.
- `GET /api/groups/:id` — grup ve üyelerin kullanıcı adı/açık anahtar/rol bilgisini döndürür.
- `POST /api/groups/:id/members` — yönetici yeni üye ekler.
- `PATCH /api/groups/:id/members/:username` — yönetici `{ "role": "admin" }` veya `{ "role": "member" }` ile rol değiştirir.
- `DELETE /api/groups/:id/members/:username` — yönetici üyeyi çıkarır; üye kendisi de gruptan ayrılabilir.
- `POST /api/groups/:id/messages` — her mevcut üye için bir şifreli zarf ister: `{ "envelopes": [{ "username": "uye", "ciphertext": "..." }] }`.
- `GET /api/groups/:id/messages` — yalnızca istekte bulunan üyenin şifreli zarfını döndürür.

Yeni eklenen üyeler, katılmadan önceki mesajların zarfına erişemez. Üyelikten çıkarılan kullanıcı, sunucu API'si üzerinden yeni grup mesajlarını alamaz; daha önce cihazına indirdiği içeriğin kopyalarını geri almak teknik olarak mümkün değildir. Üyelik değişikliği sonrasında anahtar dönemi rotasyonu sunucu API'siyle zorunlu kılınır; istemci grup arayüzünün ve gerçek çoklu cihaz akışının ayrıca uçtan uca doğrulanması gerekir.

Bu uç noktalar `feature/whatsapp-parity` dalındadır; canlı veritabanına uygulanmış veya üretime dağıtılmış değildir.

### Grup güvenlik entegrasyon testi

Bu test, gerçek PostgreSQL bağlantısı ve ayrı bir **geçici/test veritabanı** gerektirir. Üretim veritabanını kesinlikle kullanmayın. Test kayıtları veritabanında kalır; bu nedenle test için tek kullanımlık, silinebilir bir veritabanı oluşturun.

```bash
NOVA_TEST_DATABASE_URL="postgresql://..." npm run test:integration
```

Test sunucuyu ayrı bir yerel portta başlatır ve şu kontrolleri yapar: grup üyesi olmayanın mesaj gönderememesi/okuyamaması, yinelenen alıcı zarfının reddedilmesi, geçerli üyelerin mesaj gönderebilmesi ve son yöneticinin kendi rolünü düşürememesi. `NOVA_TEST_DATABASE_URL` tanımlı değilse Node test runner testi atlar. Bu testin kaynak kodda bulunması, testin gerçek PostgreSQL üzerinde çalıştırıldığı anlamına gelmez.

### Grup anahtar dönemleri (epoch)

Grup sohbetlerinde üyelik değişikliği artık yeni bir anahtar dönemi gerektirir. Sunucu `chat_groups.key_epoch` ve `key_rotation_required` alanlarıyla durumu izler; her grup üyesi için ayrı şifreli anahtar zarfı `group_key_envelopes` tablosunda tutulur.

- Grup oluşturulduğunda ilk anahtar dağıtımı yapılana kadar mesaj gönderimi kapalıdır.
- Üye ekleme/çıkarma işlemi anahtar rotasyonunu zorunlu kılar; rotasyon tamamlanana kadar yeni mesajlar reddedilir.
- Yönetici, güncel üyelerin her biri için bir sealed-box anahtar zarfı gönderir. Sunucu zarfın içeriğini okuyamaz.
- Grup mesajı önce dönem anahtarıyla secretbox kullanılarak şifrelenir; şifreli paket de her üyeye sealed-box ile teslim edilir.
- Mesajlar hangi anahtar dönemiyle şifrelendiğini taşır. Kullanıcı yalnızca kendisi için saklanmış dönem anahtar zarflarını alabilir.
- Eski dönem zarfları yeni katılanlara verilmez. Gruptan çıkarılan kullanıcı artık sunucudan eski dönem anahtarı alamaz; ancak daha önce cihazına indirdiği anahtarları veya mesajları uzaktan silmek mümkün değildir.

Bu tasarım grup üyeliği değişiminde anahtar yenilemeyi zorunlu kılar; Signal Protocol/MLS değildir, ileriye dönük gizlilik (forward secrecy) veya bağımsız kriptografik denetim iddiası taşımaz. Anahtar yöneticisinin cihazı ele geçirilirse veya anahtarları dışarı aktarırsa sunucu bunu engelleyemez.

### Çoklu cihaz oturumları

- Her tarayıcı/uygulama kurulumu için bir cihaz kimliği oluşturulur ve oturum bu kimliğe bağlanır.
- Aynı kullanıcı hesabı birden fazla cihazdan açılabilir; WebSocket bağlantıları cihaz bazında tutulur ve gelen mesajlar, teslim/okundu bildirimleri ile grup olayları kullanıcının bağlı cihazlarına dağıtılır.
- `GET /api/devices` etkin cihazları ve son görülme zamanını listeler.
- `DELETE /api/devices/:id` başka bir cihazın oturumlarını iptal eder; aktif cihazın kendisini bu uç noktadan kaldırması engellenir.
- Cihaz oturumu iptal edildiğinde sonraki API istekleri ve yeni WebSocket bağlantıları reddedilir.

**Güvenlik sınırı:** Bu ilk sürüm bağımsız cihaz anahtarları veya cihazlar arası ayrı anahtar anlaşması uygulamaz. Her cihaz, hesap şifresiyle açılan aynı hesap özel anahtarını kullanır; cihazlar arası senkronizasyon bu ortak hesap anahtarına dayanır. Bu nedenle bağımsız cihaz kimliği/anahtarı, cihaz doğrulama QR akışı ve cihaz bazlı anahtar iptali henüz yoktur. Bir cihazın özel anahtarı ele geçirilirse o hesaba ait şifreli içerik risk altındadır.

### Güvenli cihaz eşleştirme — sunucu protokolü temeli

Cihaz eşleştirme için tek kullanımlık, 10 dakika geçerli bir onay akışı eklendi:

1. Yeni cihaz kendi cihaz anahtar çiftini oluşturur ve eşleştirme isteği açar.
2. Hesaba bağlı cihazlar bekleyen isteği ve yeni cihazın açık anahtarını görüntüler.
3. Mevcut cihaz, hesap özel anahtarını yeni cihazın açık anahtarına sealed-box ile şifreleyip onay uç noktasına iletir.
4. Yeni cihaz tek kullanımlık eşleştirme token'ıyla şifreli zarfı alır; sunucu token'ı tüketir ve cihaz oturumu verir.
5. Sunucu özel anahtarın açık hâlini görmez.

API: `POST /api/devices/pairing`, `GET /api/devices/pairing/pending`, `POST /api/devices/pairing/:id/approve`, `POST /api/devices/pairing/:id/complete`.

Web istemcisinde QR kod üretme/tarama (tarayıcı desteklemiyorsa manuel kod), yeni cihazda geçici cihaz anahtarı oluşturma ve mevcut cihazdan hesap özel anahtarını sealed-box zarfıyla aktarma akışı bağlanmıştır. Bu akışın gerçek iki fiziksel cihaz üzerinde testi ayrıca yapılmalıdır. Eşleştirme, hesap özel anahtarını cihaza aktarır; dolayısıyla tek başına cihaz bazlı anahtar izolasyonu sağlamaz.


### Cihaz başına kriptografik kimlik — geçiş tasarımı

Cihaz başına bağımsız mesaj anahtarına geçiş için henüz uygulanmamış, geriye uyumlu tasarım ve test/rollout planı: [`docs/DEVICE_CRYPTO_MIGRATION.md`](docs/DEVICE_CRYPTO_MIGRATION.md). Bu belge mevcut eşleştirme anahtarını mesaj anahtarı olarak yeniden kullanmayı özellikle yasaklar; yeni protokol üretime alınmış değildir.


**Cihaz anahtarı geçişi:** İlk sunucu temeli eklendi: cihaz başına ayrı mesaj açık anahtarı kaydı ve etkin cihaz anahtarı sorgulama API'leri. Bu henüz mesajları cihaz bazında şifrelemez; istemci anahtar üretimi ve mesaj başına cihaz zarfları sonraki aşamalardır. Ayrıntı: [`docs/DEVICE_CRYPTO_MIGRATION.md`](docs/DEVICE_CRYPTO_MIGRATION.md).


**Cihaz bazlı doğrudan mesajlar:** Web istemcisi artık etkin her gönderici ve alıcı cihazı için ayrı sealed-box zarfı oluşturur. Sunucu tam cihaz zarfı kapsamını doğrular, her cihaz için ayrı saklar ve teslim onayını cihaz bazında takip eder. Etkin cihazlardan herhangi birinde mesaj anahtarı yoksa gönderim reddedilir; cihaz sessizce atlanmaz. Expo mobil istemcisi henüz bu protokole geçirilmediğinden mobil cihazlarda uçtan uca test tamamlanmamıştır. Yeni cihazlar, katılmadan önce gönderilmiş cihaz-zarfı mesajlarının geçmişine otomatik erişemez. Ayrıntılar: [cihaz anahtarı geçiş tasarımı](docs/DEVICE_CRYPTO_MIGRATION.md).

## Encrypted media status (feature branch)

The `feature/media-e2ee-foundation` branch adds a browser media path that encrypts file bytes locally with AES-256-GCM, binds ciphertext to an attachment UUID, uploads opaque ciphertext, and sends the media key only inside per-device sealed-box message envelopes. The API gates downloads on a message envelope for the requesting device. This increment is web-only; Expo media and group media remain on the legacy path. The PostgreSQL-backed upload is a prototype transport, not a scalable object-storage design. See [`docs/MEDIA_E2EE.md`](docs/MEDIA_E2EE.md) for the protocol, tests and rollout blockers. Do not describe this as Signal Protocol or production-audited encryption.
