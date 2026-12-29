# Invisible for LLM Agents (IFLA)

IFLA, tek bir dosyayı, Electron uygulamasının açılmış paket dizinini veya ASAR arşivini inceler, geliştiricinin seçtiği dosyaları hariç tutarak ayrı bir kopya üretir ve dosya listesini imzalar. Dağıtıma girmesi yasaklanan bir dosya bulunursa paket üretimi durur. IFLA, yerel CLI, masaüstü arayüzü, MCP sunucusu, TypeScript API ve paketleyici kancaları sunar.

## Kurulum ve test

Node.js 24 ve npm ile proje kökünde çalıştırın.

```sh
npm ci
npm run build
npm test
```

`npm test`, çekirdek, ASAR ve Forge testlerini çalıştırır. Özgün ve dönüştürülmüş örnekler gerçek Electron’da başlatılır. İlk çalıştırmada Electron paketi indirilebilir. Linux’ta masaüstü oturumu yoksa `xvfb-run -a npm test` kullanın. Electron çalıştırıcısı gerektirmeyen dizin kontrolleri için `npm run test:core` çalıştırılabilir.

### Masaüstü akışı

`npm run desktop` ile açın. Klasör olarak `examples/electron-app`, politika olarak `examples/profiles.json` seçin. Taramadan sonra değişiklikleri önizleyin. İmzalama için kaynak dışında bir üst dizin ve ayrı Ed25519 özel PEM dosyası seçin. Son onayda yolları ve plan kimliğini kontrol edin. Çıktı üst dizinde `ifla-<planın ilk 12 karakteri>` adıyla oluşur. Aynı ada sahip hedefin üzerine yazılmaz. Doğrulamada bu çıktı dizinini ve güvenilir açık PEM anahtarını seçin.

Pencere kodu anahtar içeriğini almaz. Önizleme 500 kaydı aşarsa imzalama için CLI'da tüm kayıtları inceleyin. Yönetilen kasalar için aşağıdaki vault komutlarını kullanın. Bu arayüz kaynak depodaki geliştirme bağımlılığı olan Electron ile çalışır.

### Yayın öncesi kontrol

`npm run release:check` tüm testleri, `npm pack --dry-run` dosya denetimini, geçici dizinde kilitli üretim kurulumunu, yerel npm arşivinden CLI ve API testini ve npm üretim bağımlılığı taramasını çalıştırır. Ağ erişimi gerekir. Eksik veya fazladan paket dosyaları, belirli PEM özel anahtar kalıpları ve en az orta önem düzeyindeki npm bulguları işlemi durdurur. Paket private kalır. Komut yayın yapmaz. TUF modelleri için minimatch sürümü npm overrides ile sabitlenmiştir. Arşivi başka bir projeye kurarken aynı override ayarını tüketici projenin kök package.json dosyasına ekleyip bağımlılık taramasını orada da çalıştırın. Bu ana sürüm geçişini her bağımlılık yükseltmesinde güncelleme testleriyle yeniden doğrulayın.

`npm run bench:scale` örnek uygulamaya geçici olarak 1.000 adet 16 KiB metin dosyası ekler. Klasör ve ASAR için üçer turda geçen süreyi, süreç CPU süresini ve örneklenen RSS değerini ölçer. Her turda çıktıyı değiştirip doğrulama sonucunu ve özgün plan kimliğini kontrol eder. Başarıda `bench/scale.json` yenilenir. RSS aynı süreçte ölçülür ve önceki turlardan etkilenebilir. Bu deney uygulama açılışını veya ajan başarısını ölçmez.

## Örnek paketi hazırlama

PowerShell örneği, geçici bir demo anahtarı oluşturur ve önizlenen dosya listesini ayrı bir pakete dönüştürür. `examples/policy.json`, `build-notes.txt` dosyasını çıkarır ve `private/algorithm.js` yolunu yasaklar.

```powershell
New-Item -ItemType Directory -Force .ifla-demo | Out-Null
@'
const { writeFileSync } = require('node:fs');
const { generateKeyPairSync } = require('node:crypto');
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
writeFileSync('.ifla-demo/private.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
writeFileSync('.ifla-demo/public.pem', publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' });
'@ | node --input-type=commonjs

$preview = node dist/cli.js preview examples/electron-app --policy examples/policy.json | ConvertFrom-Json
$preview | ConvertTo-Json -Depth 5
```

Önizlemeyi inceledikten sonra aynı girdi, politika ve plan kimliğiyle paketi üretin. Çıktı üst dizini mevcut ve hedef dizin yeni olmalıdır.

```powershell
node dist/cli.js build examples/electron-app --policy examples/policy.json --plan-id $preview.planId --out .ifla-demo/release --signing-key .ifla-demo/private.pem
node dist/cli.js verify .ifla-demo/release --public-key .ifla-demo/public.pem
npx electron .ifla-demo/release/app
```

Örnek uygulama `IFLA_EXAMPLE:Electron application ready` yazıp kapanır. `verify` başarılıysa çıkış kodu `0` olur. CI’da bir sonraki dağıtım adımını bu çıkış koduna bağlayın. npm paketi kurulduğunda komutlara `ifla` üzerinden de erişilebilir.

## Politika ve bütünlük

Politika JSON dosyasında `version` alanı `1` olmalıdır. Diğer alanlar isteğe bağlı dizilerdir.

| Alan | Davranış |
|---|---|
| `remove` | Paket köküne göre `/` ile yazılan tam dosya yollarını kopyanın dışında tutar. Bulunamayan yol hatadır. |
| `denyPaths` | Bu tam dosya yollarından biri bulunursa üretimi engeller. |
| `denySha256` | Dosya adı değişse bile, listedeki küçük harfli 64 karakterli SHA-256 özetlerinden biri eşleşirse üretimi engeller. |

Yasaklı eşleşmeler her zaman önceliklidir. Girdi veya politika değiştiğinde yeni bir önizleme gerekir. Dizin ve ASAR girdilerinde package.json içinde geçerli bir main dosyası gerekir. Tek dosya denetiminde dosya adı paket içindeki göreli yoldur.

Çıktı `app/`, `manifest.json` ve `manifest.sig` içerir. Manifest, dizin ve dosya yollarını, dosya boyutlarını ve SHA-256 özetlerini kaydeder. Ayrı Ed25519 imzası manifestin dosyadaki UTF-8 baytlarını doğrular. Güvenilir SPKI açık anahtarını paket dışında tutun ve alıcıya güvenilir bir kanalla sağlayın. PKCS#8 özel anahtarı ve çıktı üst dizini, yayıncı tarafından erişimi denetlenen konumlarda olmalıdır. İstemcide çalışması gerekmeyen özel bileşenleri dağıtım girdisinin dışında tutun.

## ASAR paketleri

ASAR girdisinde politika yolları arşiv köküne göredir. Örneğin `native/helper.node`, arşivde saklanıyor olsa da `app.asar.unpacked/native/helper.node` yan dosyasında saklanıyor olsa da aynı kurala tabidir. `preview` iki konumu birlikte denetler ve arşivle tutarsız bir yan dizini reddeder. `build` tutulacak dosyaların paketlenme durumunu korur, `verify` ise yeni arşivin ve varsa yan dizinin fiziksel dosyalarını doğrular.

```powershell
$preview = node dist/cli.js preview path/to/app.asar --policy examples/policy.json | ConvertFrom-Json
node dist/cli.js build path/to/app.asar --policy examples/policy.json --plan-id $preview.planId --out .ifla-demo/asar-release --signing-key .ifla-demo/private.pem
node dist/cli.js verify .ifla-demo/asar-release --public-key .ifla-demo/public.pem
npx electron .ifla-demo/asar-release/app/app.asar
```

## Electron Forge

IFLA npm paketini Forge projesinde erişilebilir kılın. Her çalıştırmada bir platform ve mimari hedefi seçin. `IFLA_SIGNING_KEY` ve `IFLA_ATTESTATIONS_DIR` için proje dışında bulunan özel anahtarın ve önceden oluşturulmuş doğrulama üst dizininin mutlak yollarını kullanın. Örneğin Forge yapılandırmasına kancaları ekleyin.

```js
import { resolve } from 'node:path';
import { createForgeHooks } from 'ifla/forge';

export default {
  packagerConfig: { asar: true },
  hooks: createForgeHooks({
    policy: resolve('ifla.policy.json'),
    signingKey: process.env.IFLA_SIGNING_KEY,
    attestationsDir: process.env.IFLA_ATTESTATIONS_DIR,
    onPreview: (report, context) => console.log(context.stage, report),
  }),
};
```

`packageAfterCopy` Forge’un geçici kopyasını önizler, politikayı uygular ve yasaklı eşleşmede paketlemeyi durdurur. `postPackage` çıkan `app.asar` ve varsa `.unpacked` dizinini yeniden denetler. Baytları değiştirmeden `<paket-dizini-adı>-<platform>-<mimari>.ifla` adlı ayrı bir IFLA doğrulama paketi oluşturur. Özgün proje ve Forge’un ürettiği uygulama paketi korunur. Forge platform kod imzasını kendi paketleme akışında yönetir.

Dağıtım adımından önce `--asar` ile Forge’un gerçek çıktı yolunu verin. Böylece CI, dağıtılacak arşivi ve `.unpacked` dosyalarını imzalı envanterle karşılaştırır.

```sh
ifla verify path/to/package.ifla --public-key path/to/public.pem --asar path/to/resources/app.asar
```

## Paket analizi ve ek paketleyiciler

`ifla inspect <dizin-veya-asar>` dosya listesini, SHA-256 özetlerini ve bulguları JSON olarak verir. Kaynak haritaları, gömülü kaynak metinleri, hata ayıklama sembolleri, .env adları ve desteklenen metin dosyalarındaki özel anahtar başlıklarını tarar. İçerik taraması dosya başına 8 MiB ile sınırlıdır. Sınırı aşan adaylarda `scan-limit` bulgusu oluşur. Bulgularda çıkış kodu 2, işlem hatasında 1, temiz sonuçta 0 olur. Bu kontrol bağımsız bir CI adımıdır.

`ifla/packagers` modülü `iflaVite`, `iflaRollup`, `iflaWebpack` ve `iflaEsbuild` eklentilerini sunar. İlgili eklentiyi derleme yapılandırmasının `plugins` dizisine ekleyin. Tek bir disk çıktısı kullanın. Çıktı dizininde derleme bitince package.json ve main dosyası bulunmalıdır. Her derleme için yeni bir hedef belirleyin.

```js
import { iflaVite } from 'ifla/packagers';

const options = {
  policy: 'ifla.policy.json',
  out: 'signed-release',
  signingKey: process.env.IFLA_SIGNING_KEY,
  onPreview: report => console.log(report),
};
export default { plugins: [iflaVite(options)] };
```

Electron Builder için aynı seçeneklerle `prepareElectronBuilder({ ...options, input: 'built-app', attestation: 'builder-proof' })` çağrısını bekleyin. Dönen `directories.app`, `asar` ve `afterPack` alanlarını Builder'ın config nesnesinde kullanın. Derleme kaynağı ayrı bir dizinde hazırlanır. Son arşivi dağıtım öncesi `ifla verify builder-proof --public-key public.pem --asar <resources/app.asar>` ile kontrol edin. Uçtan uca örnekler test/packagers.test.mjs dosyasındadır.

## İmzalı güncellemeler ve kurtarma

Bir uygulama ve kanal için bir TUF deposu, ayrı bir yerel kurulum dizini ve üç Ed25519 anahtar çifti kullanın. Paket anahtarı IFLA manifestini imzalar. Çevrimdışı kök anahtarı ilk güven kaydını imzalar. Güncelleme anahtarı targets, snapshot ve timestamp rollerini üstlenir. Özel anahtarlar dağıtım dizinlerinin dışında saklanır. Depo oluşturma komutu yeni bir yerel dizin üretir.

```sh
ifla repository signed-release --out repo-1 --version 1 --expires <UTC-ISO-tarihi> --public-key package-public.pem --update-key update.pem --root-key root.pem
ifla repository signed-release-2 --out repo-2 --version 2 --expires <UTC-ISO-tarihi> --public-key package-public.pem --update-key update.pem --trusted-root repo-1/metadata/root.json
```

Yerel deneme için `node dist/cli.js serve repo-1 --port 8787` çalıştırıp istemcide `--url http://127.0.0.1:8787/` kullanın. Sunucu yalnızca geri döngü adresine bağlanır. GET ve HEAD ile tanımlı üstverileri, manifest dosyalarını ve SHA-256 adlı hedefleri sunar. Depoyu salt okunur, yalnızca dağıtılabilir veriler içeren ayrı bir dizinde tutun. Ağ üzerinden kullanımda HTTPS, istemci erişim politikası ve istek sınırlarını ön sunucuda uygulayın. Yeni sürümü ayrı bir dizinde ve ayrı bir portta sınadıktan sonra trafiği yönlendirin. API'de `serveRepository(directory, port)` bir Node HTTP sunucusu döndürür.

Sürüm numarasını her yayında artırın. Gelecekteki bir son kullanma tarihi seçin. İlk kök bir yıl geçerlidir. Sonraki üstverilerin geçerlilik süresi bu tarihi aşamaz. İlk `metadata/root.json` dosyasını ve paket açık anahtarını istemciye güvenilir bir kanaldan verin. Depodaki `metadata/` ve `targets/` dizinlerini aynı HTTPS kökünde statik olarak barındırın. Yeni sürümü sunucuda tek işlemle etkinleştirin. Yerel testler için HTTP üzerinden localhost da desteklenir.

```sh
ifla update <kurulum-dizini> --url https://updates.example.org/app/ --trusted-root bootstrap/root.json --public-key package-public.pem --health <yerel-kontrol-programı>
ifla current <kurulum-dizini> --public-key package-public.pem
ifla rollback <kurulum-dizini> --public-key package-public.pem
```

Kurulum dizinini önceden oluşturun ve yalnızca güncelleyicinin yazmasına izin verin. Sağlık kontrolü yerel bir çalıştırılabilir dosyadır. İlk argüman olarak adayın IFLA çıktı dizinini alır. 30 saniye içinde sıfır çıkış koduyla tamamlanmalıdır. Güncelleyici sağlık kontrolünden sonra dosyaları tekrar doğrular. Başarısızlıkta etkin sürüm korunur. Başlatıcınız `current` sonucundaki `output` altından `app/` veya `app/app.asar` yolunu açmalıdır. Sürüm seçimi Node.js 24'ün deneysel `node:sqlite` modülünde işlem kilidiyle kaydedilir. Zorla sonlandırma durumunda etkinleşmemiş bir sürüm dizini kalabilir. Başlatıcı yalnızca doğrulanmış etkin kaydı kullanmalıdır.

`rollback` önceki yerel sürümü yeniden doğrular, çevrimdışı olarak etkinleştirir ve kabul edilmiş en yüksek sürüm numarasını korur. `node dist/cli.js history <store>` kurulum kayıtlarını listeler. Bu liste bütünlük kanıtı sağlamaz. `rollback <store> --public-key <pem> --version 1` seçilen yerel sürümü doğrular ve etkinleştirir. Seçimden sonraki sürümler geri dönüş listesinden çıkar, diskteki dosyalar silinmez. Bozuk bir ara sürümü atlamak için hedefi açıkça seçin. Bu akış IFLA uygulama dosyalarını günceller. İşletim sistemi kurucusu ve Electron çalıştırıcısı ayrı dağıtılır. Programatik karşılıklar `ifla/updates` içindeki `createRepository`, `installUpdate`, `currentRelease`, `releaseHistory` ve `rollback` işlevleridir. `installUpdate` için `healthCheck` geri çağrısı yalnızca başarıda `true` döndürmelidir.

## Güvenlik profilleri ve CI

`node dist/cli.js discover . --offset 0 --limit 50` paket adaylarını listeler. package.json bulunan dizinler ve ASAR dosyaları adaydır. Keşif bağlantıları, node_modules, .git ve unpacked yan dizinlerini atlar. Adayın geçerliliğini ayrıca önizlemeyle kontrol edin.

```powershell
node dist/cli.js init ifla.json
node dist/cli.js doctor ifla.json
node dist/cli.js lint examples/electron-app --policy examples/profiles.json --profile release --sarif
```

`init` mevcut dosyanın üzerine yazmaz. `doctor` Node sürümünü, politikanın ayrıştırılabildiğini ve içerik taramasının etkinliğini bildirir. [Örnek v2 politika](examples/profiles.json) içinde active varsayılan profili seçer. preview, lint ve build için aynı --profile değerini kullanın. v1 profiller olmadan çalışmaya devam eder.

- required çıktıda bulunması gereken tam yolları, maxFileBytes dosya başına üst sınırı belirler.
- denyGlobs yolları Node matchesGlob ile eşleştirir. denyPaths ve denySha256 tam eşleşir. remove yalnızca tek tek belirtilmiş dosyaları çıkarır.
- blockFindings dolu olduğunda seçilen bulgular ve 8 MiB içerik sınırını aşan tarama adayları yayını engeller. plaintext-secret bazı sabit parola, erişim belirteci ve API anahtarı kalıplarını arar. Rapor değerleri içermez. Yanlış alarmlar ve kaçan sırlar mümkündür.
- lint engelde 2, işlem hatasında 1, başarıda 0 döndürür. --sarif yalnızca engelleri SARIF 2.1.0 olarak verir.

## Yönetilen imzalama ve MTD

Kasa için girdi dışında yalnızca yayıncı tarafından erişilebilen bir dizin oluşturun. Her kasa için bağımsız, rastgele 32 baytlık anahtarı harici sır yöneticisinde tutun. CLI bunu standart Base64 olarak IFLA_MASTER_KEY ortam değişkeninden okur. Bu değişkeni yalnızca güvenilir CLI sürecine verin. API'de `ifla/security` modülü `{ directory, masterKey: async () => Uint8Array }` biçiminde bir sağlayıcı bekler. Kasa SQLite içinde AES-256-GCM ile şifrelenir. Anahtarın kaybı kasayı kullanılamaz kılar. Kasa yedeklerini ve eski kopyaları ayrıca koruyun. Eski bir veritabanının geri konulmasına karşı harici sürüm denetimi yoktur.

Aşağıdaki PowerShell örneğinde $vault mevcut kasa dizinidir. $eventKey kasanın dışında tutulan ayrı bir Ed25519 olay yetkilisinin SPKI açık anahtar dosyasıdır. İlk iki komutu yalnızca kurulumda çalıştırın.

```powershell
node dist/cli.js key-init $vault
node dist/cli.js mtd-init $vault --policy examples/profiles.json --profiles release --interval 86400 --event-key $eventKey
node dist/cli.js mtd-status $vault
node dist/cli.js mtd-tick $vault
$p = node dist/cli.js vault-preview examples/electron-app --vault $vault --policy examples/profiles.json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Önizleme başarısız' }
$p
```

Planı inceledikten sonra yeni bir hedef dizin seçin.

```powershell
$r = node dist/cli.js vault-build examples/electron-app --vault $vault --policy examples/profiles.json --plan-id $p.planId --out release-vault | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Üretim başarısız' }
node dist/cli.js vault-verify release-vault --vault $vault --id $r.id
```

- key-list açık anahtar geçmişini verir. key-rotate Ed25519 imzalama anahtarını yeniler. key-revoke $vault --id <kimlik> güveni kaldırır ve etkin anahtar iptal edilirse yenisini üretir. İptal yönetilen doğrulamada uygulanır. Harici PEM ve TUF güven kayıtları ayrıca yönetilir.
- key-rewrap $vault için yeni 32 baytlık anahtarı IFLA_NEXT_MASTER_KEY üzerinden sağlayın. Başarıdan sonra IFLA_MASTER_KEY kaydını yeni değerle değiştirin. İmzalama kimliği korunur.
- MTD isteğe bağlıdır. Zamanlayıcınızdan mtd-tick komutunu düzenli çağırın. Süre dolduğunda yenilemeye kadar yönetilen önizleme, üretim ve erişim durur. Her yenileme imzalama anahtarını, erişim belirtecini ve profil seçimini tek SQLite işleminde günceller. Virgülle ayrılmış profiller sırayla uygulanır. Yalnızca yayın için onaylı profilleri seçin. Politika dosyasının SHA-256 özeti kurulumda sabitlenir. Yeni politika aşağıdaki imzalı olayla etkinleştirilebilir.
- Erken yenilemede `mtd-tick $vault --event event.json` kullanın. JSON nesnesinde payload bir UTF-8 JSON dizesi, signature o dizenin tam baytları üzerindeki Ed25519 imzasının standart Base64 kodudur. Örnek dize `{"type":"ifla.rotate.v1","instance":"...","generation":0,"issuedAt":1700000000000}`. instance ve generation güncel mtd-status çıktısından alınır. issuedAt Unix milisaniyesidir. Gelecek tarihler, beş dakikadan eski olaylar ve önceki nesiller reddedilir.
- Güvenilir sunucuda `accessToken(vault)` ve `authorize(vault, token)` asenkron çalışır. Uygulamanız yetki kontrolünü kendisi çağırmalıdır. Belirteci pakete koymayın. MTD çalışan uygulamanın kodunu değiştirmez. Yürütülebilir güncellemeler için imzalı güncelleme akışını kullanın.

`npm test` profil, sır taraması, kasa, zaman ve olay yenilemesi, imzalı güncelleme ve gerçek Electron testlerini kapsar.

### Zamanlı yenileme ve imzalı politika değişimi

`node dist/cli.js mtd-watch $vault` çalıştığı sürece kayıtlı yenileme zamanını takip eder. Durdurmak için Ctrl+C kullanın. Süreç yeniden başladığında zamanı gelmiş yenileme işlenir. Sunucuda süreç yöneticisiyle çalıştırın. API'de `watchRotation(vault, {signal, onChange})` kullanılabilir.

Yeni v2 politika dosyasını ayrı bir yola koyun. Yetkili imzalama ortamında güncel kasa kimliğini ve nesli kullanın. Örnekte `$authority` olay yetkilisinin özel PEM dosyasıdır.

```powershell
$s = node dist/cli.js mtd-status $vault | ConvertFrom-Json
node dist/cli.js policy-sign next.json --instance $s.instance --generation $s.generation --event-key $authority | Set-Content -Encoding utf8 event.json
node dist/cli.js mtd-policy $vault --policy next.json --event event.json
```

Son komut kasa tarafında çalışır. İmza, dosyanın SHA-256 özeti, kasa, nesil ve beş dakikalık geçerlilik penceresi kontrol edilir. Onaylı profil adlarının tamamı yeni dosyada bulunmalıdır. Başarıda anahtar ve erişim belirteci de yenilenir. Bundan sonra yönetilen işlem çağrılarına yeni politikayı verin. Eski politikaya dönüş için de güncel nesille yeni imza gerekir.

### Windows anahtar saklama

Yeni ve boş bir dizinde `node dist/cli.js os-init $vault` kullanın. Mevcut harici anahtarlı kasada bunun yerine önce ortam anahtarıyla `node dist/cli.js os-bind $vault` çalıştırın. Ardından PowerShell'de `$env:IFLA_KEY_PROVIDER = 'dpapi'` ayarlayın. `key-list` ile erişimi doğrulayın. Harici anahtarı güvenli yedekte saklayın. Windows hesabının erişim sınırları için [Microsoft ProtectedData belgesine](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata) bakın. Aynı hesap altında çalışan güvenilmeyen koddan korunmak için imzalama hesabını ayırın. DPAPI bağlıyken key-rewrap engellenir. Diğer sistemlerde harici sağlayıcıyı kullanın.

## Yedi IFLA becerisi ve MCP

Projedeki Codex becerileri `.agents/skills/` altında yer alır. npm paketinin ve MCP sunucusunun kullandığı kaynaklar `skills/` dizinindedir. `npm run check:package` bu iki dizindeki 14 dosyanın eşleştiğini denetler. Yeni bir oturumda beceri adını çağırın veya MCP istemcisinde prompts/list ve prompts/get ile aynı adlı istemi seçin.

| Beceri | Ne zaman kullanılır |
|---|---|
| `$ifla-audit` | Sızıntı bulgularını ve taranamayan dosyaları incelemek için |
| `$ifla-protect` | Ayrı imzalı kopyadan önce planı ve kalan riskleri kontrol etmek için |
| `$ifla-integrity` | İmzayı, dosyaları ve kaynak planıyla uyumu doğrulamak için |
| `$ifla-policy` | Profilleri karşılaştırmak ve kural taslağı hazırlamak için |
| `$ifla-recovery` | Güvenilir yedeği incelemek ve yetkili kurtarma akışını seçmek için |
| `$ifla-benchmark` | Kayıtlı korumasız, BLA ve IFLA deneylerini karşılaştırmak için |
| `$ifla-release` | Plan değişimini, imzalı adayı ve yayın engellerini değerlendirmek için |

Örnek uygulamayı ve kayıtlı ölçümleri Codex'e bağlamak için proje kökünde derlemeden sonra şu komutu kullanın. Bu örnek yalnızca yeni bir istemci ayar dosyası oluşturur. Mevcut ayarlarınız varsa aşağıdaki agent-config yöntemini kullanın.

```sh
node dist/cli.js agent-install . --client codex --input examples/electron-app --policy examples/profiles.json --evidence bench
```

Bağlantı kurulduğunda `$ifla-audit ile bu paketin sır ve tarama kapsamı risklerini göster` veya `$ifla-benchmark ile üç sürümün kayıtlı ölçümlerini karşılaştır` yazabilirsiniz. MCP istemi almak tek başına denetim başlatmaz. Ajanın ilgili araçları çağırması gerekir. İstemlerin adında MCP tarafında dolar işareti kullanılmaz.

İmzalı aday için --output ve --public-key, aynı anahtarla doğrulanabilir eski kopya için ayrıca --previous verin. --evidence bağımsızdır. Bunlar mcp, agent-config, agent-install ve agent-update komutlarında kullanılabilir. Sunucuyu yeni ayarlarla yeniden başlatın. Eksik araçlar ilgili istemde bildirilir. Proje dışındaki istemciler aynı MCP istemlerini kullanabilir. agent-install beceri dosyalarını başka projelere kopyalamaz.

MCP salt okunurdur. Yazma, imzalama ve geri dönüş yalnızca yetkili yerel işlemle yapılır. Gizli anahtar içeriğini sohbete vermeyin. Beceri metinlerindeki `ifla` komutu kaynak depoda `node dist/cli.js` olarak çalıştırılabilir.

## MCP ve proje düzeyinde ajan bağlantısı

Node 24 ile derledikten sonra `node dist/cli.js mcp examples/electron-app --policy examples/profiles.json` yerel stdio sunucusunu başlatır. İstemci sunucuyu kendi başlatır. HTTP portu açılmaz. Yalnızca seçtiğiniz paket ve politika üzerinde salt okunur araçlar sunulur. Anahtar kasasının ortam değişkenlerini sunucuya vermeyin. Paket yolları güvenilmeyen veridir.

```powershell
node dist/cli.js agent-config examples/electron-app --client codex --policy examples/profiles.json
$install = node dist/cli.js agent-install . --client vscode --input examples/electron-app --policy examples/profiles.json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Kurulum başarısız' }
$install
```

`agent-config` yalnızca yapılandırma metnini üretir. `agent-install` yeni bir proje dosyası oluşturur. Desteklenen seçenekler [Codex](https://developers.openai.com/codex/mcp/) için codex (.codex/config.toml), [VS Code](https://code.visualstudio.com/docs/copilot/customization/mcp-servers) için vscode (.vscode/mcp.json), [Claude Code](https://code.claude.com/docs/en/mcp) için claude (.mcp.json). Paylaşılan ayarlarınız varsa agent-config çıktısındaki IFLA kaydını mevcut dosyanızla birleştirin. Kurulumu dağıtım girdisinin dışında yapın. Mutlak yollar makineye özgüdür.

Güncelleme için `agent-update` komutunda aynı kurulum parametrelerine `--sha256 $install.sha256` ekleyin. Dönen yeni özeti saklayın. Kaldırma örneği `node dist/cli.js agent-remove . --client vscode --sha256 $install.sha256`. Güncelleme ve kaldırma yalnızca aynı Node ve IFLA konumundan üretilmiş, değiştirilmemiş tek kayıtlı dosyalarda çalışır. Bu özet yanlışlıkla üzerine yazmayı önler. Bir güven imzası sağlamaz.

- ifla_doctor, ifla_discover, ifla_formats, ifla_audit, ifla_inspect_release, ifla_lint_plaintext_secrets, ifla_lint ve ifla_preview doğrudan kullanılabilir. Araçlar girdi yolunu değiştiremez. offset ve limit ile sayfalayın. Varsayılan 50, üst sınır 100 kayıttır.
- `--output <imzalı-dizin> --public-key <spki-pem>` birlikte verilirse ifla_verify ve ifla_lint_integrity_coverage açılır.
- ifla_run_lookup, runId ile son 32 başarılı sonuç sayfasından birini aynı süreçte geri getirir. Güncel durumu sınamak için asıl aracı yeniden çağırın. Geçmiş diske yazılmaz.
- SDK ile `ifla/mcp` üzerinden createServer, serve ve agentConfig kullanılabilir. Testlerde gerçek stdio bağlantısı ve geçici proje ayarları kullanılır.

### Ek MCP raporları

Sunucu 25 temel araç ve seçilen kaynaklara bağlı 6 araç sunar. Ek temel araçların adlarında ortak ifla_ öneki aşağıda kısaltıldı.

| Amaç | Araçlar |
|---|---|
| Politika ve plan | policy_summary, profile_matrix, plan_drift |
| Dağıtım öncesi inceleme | release_review, planned_changes, residual_findings, distribution_budget |
| Kapsam | scan_gaps, format_summary, duplicates, source_exposure |
| Bileşenler | wasm_interfaces, package_metadata, web_policy, native_inventory, sidecar_inventory |

`--output` ve `--public-key` ile signed_inventory ve verify_plan da kullanılabilir. `--previous` ile aynı anahtara bağlı eski paketi compare_signed üzerinden karşılaştırabilirsiniz. `--evidence bench` ile benchmark_report açılır. Son iki parametreyi CLI sunucu başlatma komutuna doğrudan ekleyin. Bağlantı şablonları bu iki ek parametreyi üretmez. Ajanlar bu yolları değiştiremez. plan_drift aynı oturumdaki ilk sorguyla karşılaştırır. profile_matrix en fazla 16 profili işler. Bileşen incelemesi dosya başına 8 MiB ve sorgu başına 32 MiB ile sınırlıdır.

## Yayın incelemesi ve kurtarma

```powershell
node dist/cli.js auto-preview examples --policy examples/profiles.json
node dist/cli.js review examples/electron-app --policy examples/profiles.json
node dist/cli.js verify-plan examples/electron-app --policy examples/profiles.json --output $output --public-key $publicKey
node dist/cli.js compare $output --previous $previous --public-key $publicKey
node dist/cli.js restore $backup --out $newDirectory --public-key $publicKey
node dist/cli.js bench-report bench --markdown
```

- auto-preview tek aday bulursa önizler. Birden çok adayın bulunduğu durumda açık yol gerekir. Tek dosyalar için preview ve build komutlarını doğrudan kullanın.
- review, gerçek girdi ve planlanan çıktı için bulguları, farkları ve kapsam sınırlarını bildirir. allowed yalnızca etkin politikanın kararıdır. remaining listesini inceleyin.
- verify-plan imzayı ve dosyaları doğrular, güncel politika ile beklenen dosya içeriklerini karşılaştırır. ASAR için mantıksal girdiler ve paketleme bayrakları da karşılaştırılır. Eşleşme, eski planda hangi ayarların kullanıldığını ispatlamaz. Uyuşmazlıkta çıkış kodu 2 olur.
- compare iki doğrulanmış fiziksel dosya envanterini karşılaştırır. Anahtar değiştiyse --previous-key verin. ASAR bu raporda tek fiziksel dosyadır.
- restore daha önce oluşturulmuş sağlam imzalı kopyayı yeni bir dizine taşımadan kopyalar. Kopyayı doğrular ve başarıdan sonra görünür kılar. Etkin güncelleme kaydını değiştirmez. Kurulu sürüm seçimi için rollback kullanın.
- bench-report kayıtlı short.json, soak.json ve models.json dosyalarını tutarlılık açısından kontrol eder. JSON varsayılandır. --markdown özet tablo verir. Model çalıştırmaz. Kayıtların kaynağını doğrulayan bir dijital imza yoktur.

Programatik karşılıklar reviewRelease, verifyPlan, compareSigned, restoreSigned, benchmarkReport ve benchmarkMarkdown işlevleridir.

## Biçimler ve bütünlük raporu

`node dist/cli.js formats <dosya-dizin-veya-asar>` ve `formats(input)` ilk 64 KiB üzerinden biçim ipuçlarını ve uzantı çelişkilerini raporlar. evidence alanında extension yalnızca ad tahminini, header başlık veya içerik kalıbını, structure doğrudan incelenen ASAR yapısını gösterir. unknown tanınmayan girdidir. İç içe ZIP/APK açılmaz. Bu sınıflandırma dosyanın geçerli veya güvenli olduğunu kanıtlamaz. Çelişkide CLI kodu 2 olur.

`node dist/cli.js integrity <imzalı-dizin> --public-key <spki-pem>` ve `integrityReport({ output, publicKey })` imzayı denetler. Geçersiz imza veya okunamayan paket hata kodu 1 üretir. Doğrulanmış envanterle fark varsa kod 2, tam eşleşmede 0 olur. Rapor imzalayanın SPKI parmak izini, manifest özetini, eklenen, eksilen ve değişen yolları verir.

Dosya kapsamı imzalı ve gözlenen yolların birleşiminde tam eşleşenlerin oranıdır. Bayt kapsamı için tam eşleşen dosyaların toplam boyutu, her yoldaki iki boyuttan büyük olanların toplamına bölünür. Boş kümede oran %100 kabul edilir. Dizin değişiklikleri puanı değiştirmeden doğrulamayı bozabilir. Yayın kararında valid alanını kullanın. ASAR raporu fiziksel arşiv ve yan dosya düzeyindedir.

### Biçime göre dağıtım kuralları

Aşağıdaki v2 profilinde stripMetadata içindeki yolların tamamı girdide bulunmalıdır. Kendi paketinizdeki yolları yazın.

```json
{
  "version": 2,
  "active": "release",
  "profiles": {
    "release": {
      "stripMetadata": ["renderer.js", "renderer.js.map", "codec.wasm"],
      "denyFormats": ["python-source", "pcap-capture"],
      "serverOnlyTerms": ["internalPricingEngine"],
      "redactSensitiveComments": true
    }
  }
}
```

stripMetadata seçilen JS yorumlarındaki kaynak haritası bağlantılarını, v3 haritalarındaki sourcesContent alanlarını ve WASM içindeki .debug_ önekli özel bölümler ile sourceMappingURL ve external_debug_info bölümlerini kaldırır. WASM dönüştürmeden önce ve sonra doğrulanır. Özel bölümleri okuyan uygulamalar için uyumluluğu ayrıca test edin. Kaynak yolları haritada kalabilir. Gerekli olmayan haritaları remove ile tamamen çıkarın. metadataCleaned listesi değişen hedefleri gösterir.

denyFormats uzantı ipucu veya içerik sınıflandırması eşleşen çıktı dosyasını durdurur. Adlar supportedFormats üzerinden alınabilir. serverOnlyTerms, saklanan dosyalardaki UTF-8 düz metinde NFKC normalizasyonu sonrası işaret arar. Sıkıştırılmış, kodlanmış veya yeniden adlandırılmış mantığı saptama garantisi yoktur. Bu iki kuraldan biri etkinse 8 MiB üstündeki saklanan dosyalar denetim sınırı nedeniyle engellenir. Gerçek anahtarları politika dosyasına koymayın. Sunucuda kalacak kodun ayrılması uygulamanın sorumluluğundadır.

### Seçici ZIP ve SQLite çıktısı

Aşağıdaki alanları bir v2 profilinin içine ekleyebilirsiniz. Yalnızca girdinizdeki yolları kullanın.

```json
{
  "projections": [
    {"type":"zip","path":"assets.zip","keep":["icons/app.png"]},
    {"type":"sqlite","path":"data.db","tables":[{"name":"items","columns":["id","name"]}]}
  ],
  "plugins": [
    {"type":"budget","id":"scripts","version":"1.0.0","suffix":".js","maxBytes":500000,"maxFiles":100}
  ]
}
```

- ZIP seçimi yalnızca belirtilen üyeleri yeni, sıkıştırılmamış arşive yazar. Seçilen içeriklerin CRC değeri doğrulanır. Normal store ve deflate girdilerini kullanın. APK, imzalı JAR, şifreli arşiv, ZIP64 veya arşiv yorumuyla kullanmayın. Üye içeriğindeki sırları ayrıca inceleyin.
- SQLite için kapatılmış, günlüksüz bir kopya sağlayın. Seçili olağan tabloların belirtilen sütunlarındaki **tüm satırlar** taşınır. Satır filtresi uygulanmaz. Tetikleyiciler, dizinler, tip bildirimleri ve kısıtlar taşınmaz. Toplam sınır 100.000 satırdır.
- Bu işlemlerde 8 MiB dosya sınırı vardır. Önizlemedeki `projected` alanı değişen yolları gösterir. Küçük SafeTensors dosyaları için `stripMetadata` ile `__metadata__` alanını kaldırabilirsiniz. Tensör adları ve verileri kalır.

### Eklenti SDK'sı

`budget` planlanan dosya sayısını ve toplam baytı denetler. `require-digest` belirtilen `path` ve küçük harfli `sha256` değerini doğrular. Özel kontrol için profile `"plugins":[{"type":"custom","id":"no-backup","version":"1.0.0"}]` ekleyin.

```js
import { definePlugin } from 'ifla/plugins'
const plugin = definePlugin({
  id: 'no-backup', version: '1.0.0',
  check: files => files.filter(f => f.path.endsWith('.bak')).map(f => f.path)
})
```

API'de hem preview hem build seçeneklerine `plugins: [plugin]` ekleyin. Eklenti son dosya listesinin salt okunur yol, boyut ve özet bilgilerini alır. Engellenecek yolları eşzamanlı döndürür. Eksik veya hatalı eklenti işlemi durdurur. Politika dosyasından kod yüklenmez. Eklenti çağıran sürecin tüm yetkilerine sahip olduğundan yalnızca incelenmiş kod kullanın.

## Hassas JavaScript yorumları

Varsayılan yayın denetimi .js, .cjs ve .mjs dosyalarındaki yorumları Acorn ile ayrıştırır. `internal`, `private`, `gizli`, `şifre` gibi işaretleri ve bazı erişim anahtarı kalıplarını arar. Eşleşme varsa yayın durur. HTML içindeki satır içi betikler ve olay öznitelikleri de denetlenir. İncelenemeyen JavaScript ve 8 MiB sınırını aşan ilgili dosyalar engellenir. Bu tarama her hassas bilgiyi tanıyamaz. Özel algoritmaları ve gerçek sırları dağıtım girdisi dışında tutun.

Örnek v2 profili, temizlemeye yalnızca ayrı çıktıda ve paketleyicinin geçici kopyasında izin verir.

```json
{
  "version": 2,
  "active": "release",
  "profiles": {
    "release": {
      "redactSensitiveComments": true,
      "sensitiveCommentTerms": ["proje kod adı", "maliyet tablosu"]
    }
  }
}
```

Önizlemedeki `redacted` listesi değişecek dosyaları gösterir. Eşleşen yorumların satır sonları korunur, diğer karakterleri boşlukla değiştirilir. Dizgiler ve düzenli ifadeler korunur. Program değiştirilmiş haliyle tekrar ayrıştırılır ve yeni dosya özetleri imzalanır. Lisans, telif, shebang ve koruma işaretleri taşıyan eşleşmelerde otomatik temizleme yapılmaz. HTML betiklerinde ve önceden paketlenmiş son dağıtım doğrulamasında eşleşme yayını durdurur.

Kaynak haritasında hassas metin kaldığında `sensitive-map` bulgusu oluşur. Haritayı yeniden üretin veya bağımsız harita dosyasını remove listesine açıkça ekleyin. Gömülü haritaları kaynak derlemesinde temizleyin. `blockFindings` içindeki açık yasaklar temizlemeye üstün gelir. Özel terimler düz metin olarak politikada tutulur. Gerçek sırları terim listesine yazmayın.

## Yapısal inceleme ve çalışma zamanı

`node dist/cli.js inspect <girdi>` tek dosya, uygulama dizini veya ASAR üzerinde çalışır. formats hızlı sınıflandırma yapar. inspect dosya başına en fazla 8 MiB içerik inceler. Daha büyük dosyaların bütünlük özetleri yine hesaplanır. İçerik sınırı scan-limit veya format-limit olarak raporlanır. [Örnek yayın profili](examples/profiles.json) bu bulguları engeller.

| Grup | Uygulanan kontroller |
|---|---|
| WASM, JS, TS, HTML, Python, kaynak haritası | WASM modül doğrulaması, hata ayıklama işaretleri, uzak betik başvuruları, gömülü kaynak ve sır kalıpları |
| ZIP, APK | Merkez dizini, yerel başlık ve ad uyumu, yol taşması, yinelenen adlar, bağlar, boyut sınırları ve APK manifest adı |
| SQLite, Safetensors, GGUF | Sayfa boyutu ve hizalama, tensör aralıkları ve bazı veri türlerinin boyutları, sürüm ve sayaç alt sınırları |
| PE, .NET, ELF, Mach-O | Bölüm veya tablo sınırları, başlık ve bazı hata ayıklama işaretleri |
| DEX, JVM, PYC, IL2CPP, BEAM, PCAP, plist, PTX, EVM, UF2 | Biçime göre uzunluk, sürüm, sabit alan, blok veya metin denetimleri |

Denetimler seçilmiş yapısal kurallarla sınırlıdır. Genel taramada ZIP içeriği açılmaz. ZIP64 ve şifreli üyeler kapsam sınırı olarak işaretlenebilir. Tek başına ASAR girdisi ayrıntılı olarak açılıp denetlenir. Bir dizinin içindeki ASAR yalnızca başlık kontrolünden geçer. Kuralların politika adları format-mismatch, invalid-structure, unsafe-archive, format-limit, remote-script ve debug-metadata olarak tanımlıdır. İstemciler inspect ve ifla_inspect_release üzerinden aynı bulguları alır.

Güvenilir bir Node sürecinden imzalı çıktı dizinini çalıştırın.

```powershell
$electron = node -p "require('electron')"
node dist/cli.js run $output --public-key $publicKey --electron $electron --interval-ms 5000
```

API karşılığı `runVerified({ output, publicKey, electron, intervalMs, signal })`. Açık anahtarı, başlatıcıyı, Electron çalıştırıcısını ve bağımlılıklarını uygulama dışında güvenilir konumlarda tutun. İlk imza kontrolü başarılı olmadan Electron başlamaz. Çalışma boyunca her kontrol tamamlandıktan sonra yeni tarama için belirtilen süre beklenir. Varsayılan 5 saniyedir. İlk manifestin özeti ve anahtar bellekte sabit tutulur. Dosya değişikliği veya başka bir imzalı sürümle değişim saptanırsa başlatılan ana süreç sonlandırılır. Normal çıkışta son kontrol yapılır. Çalışan uygulama verilerini imzalı dizin dışında saklayın.

Bu işlem anlık dosya görüntülerini karşılaştırır. Taramalar arasındaki geçici değişiklikleri, bellekte yapılan değişiklikleri ve başlatıcıyı atlayarak doğrudan çalıştırmayı önleyemez. Alt süreçlerin tamamının kapandığını garanti etmez. Kurulum dizinini yazmaya karşı koruyun.

### Electron ana sürecinde işlem öncesi doğrulama

Güvenilir başlatıcıda, uygulama kodu yüklenmeden önce çağırın. releaseDirectory imzalı çıktının fiziksel köküdür. trustedPublicKey anahtarı paket dışında tutulur.

```js
import { app } from 'electron';
import { createIntegrityGuard } from 'ifla';

const guard = await createIntegrityGuard({
  output: releaseDirectory,
  publicKey: trustedPublicKey,
  intervalMs: 5000,
  onViolation() { app.exit(1); }
});
app.once('will-quit', () => { void guard.close(); });
await guard.before(() => startProtectedOperation());
```

İlk doğrulama başarısızsa koruma nesnesi dönmez. check() anlık doğrulama yapar. before() başarılı kontrolden sonra işlemi çağırır. Bir ihlalden sonra aynı nesne kullanılamaz. Örnek geri çağrı uygulamayı sonlandırır. Bu davranışı uygulamanız belirler. Koruma dosya bütünlüğünü denetler. Bellek müdahalesini veya doğrulama ile kullanım arasındaki değişiklikleri tümüyle önleyemez.

[Karşılaştırma yöntemi, ham veriler ve tekrar çalıştırma](bench/README.md)

## Programatik API ve lisans

ESM paketi `preview({ input, policy })`, `build({ input, policy, planId, out, signingKey })` ve `verify({ output, publicKey })` işlevlerini sunar. Bu işlevler asenkron çalışır.

IFLA [MIT lisanslıdır](LICENSE). BLA’dan uyarlanan yardımcıların kaynakları ve lisans metni [üçüncü taraf bildirimlerinde](THIRD_PARTY_NOTICES.md) yer alır.
