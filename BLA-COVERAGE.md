# IFLA ve BLA işlev karşılaştırması

Referans [BLA 37dddd421091399f88604660711e1c55ea304580](https://github.com/qybaihe/bla/tree/37dddd421091399f88604660711e1c55ea304580). Bu envanter, kaynakta tanımlanan yetenekleri ve IFLA kabul testlerini eşler. [Deneyler](bench/README.md) kısa ve 10 dakikalık Electron ölçümlerini ve iki yerel modelle tek dosya seçimine dayalı görevleri kapsar. Genel ajan direnci bu deneylerden çıkarılamaz.

## Dört ana işlev

| İşlev | IFLA'da denenmiş davranış | Açık fark |
|---|---|---|
| Paket analizi | inspect, preview, dosya listesi, kaynak haritaları, ASAR ve unpacked denetimi, sayfalı aday keşfi, profil denetimi, SARIF, açık metin sır kalıpları | Bazı dillerde yalnızca başlık ve içerik taraması var. Otomatik seçim tek adayla sınırlı |
| Dönüştürme | Tek dosyada imzalı çıktı, kaynak haritası ve WASM üstveri temizliği, hassas JavaScript yorumlarını engelleme veya temizleme, tam yolla dosya çıkarma, bağımsız imzalı kopya, ASAR yeniden paketleme, Forge, Builder, Rollup, Vite, Webpack ve esbuild | BLA'ya özgü yoğunluk ayarları, biçimlerin tümünde tam yeniden yazma |
| Bütünlük | Ed25519 manifesti, SHA-256 envanteri, harici anahtar ve dağıtılacak ASAR doğrulaması, TUF güncellemeleri, şifreli kasa, imza anahtarı yenileme ve iptal, dosya ve bayt kapsamı, dış başlatıcıda ve ana süreçte aralıklı doğrulama, işlem öncesi kontrol ve plan eşleştirme | BLA'ya özgü ikili dosya yardımcı bileşenleri |
| Kurtarma | Etkin sürüm seçimi, çevrimdışı çok sürümlü geri dönüş, imzalı yedekten yeni dizine geri yükleme, kesinti sonrası yeniden kurulum, eski sürüm reddi | BLA'nın derleme dizinine yerinde uygulama ve çok nesilli dosya yedeklerinden geri yükleme modeli |

Kanıtlar test/core.test.mjs, test/asar.test.mjs, test/inspect.test.mjs, test/forge.test.mjs, test/packagers.test.mjs ve test/updates.test.mjs dosyalarındadır. test/policy.test.mjs ve test/security.test.mjs profil, anahtar ve MTD kontrollerini sınar. IFLA çekirdeği özgün girdiyi koruduğu için derleme dizininde yerinde değişiklik yapan bir apply komutu sunmaz.

IFLA’nın MTD akışı zaman veya imzalı olayla onaylı profil, erişim belirteci ve imzalama anahtarını yeniler. Çalışma zamanı kod dönüşümü ya da ajan davranışına müdahale içermez.

## Biçimler

[ArtifactFormat](https://github.com/qybaihe/bla/blob/37dddd421091399f88604660711e1c55ea304580/src/core/types.ts) içinde directory ve unknown dışında 26 biçim tanımlı.

- Electron ASAR için IFLA, yapısal inceleme ve yeniden paketleme sağlar.
- JavaScript, TypeScript, HTML ve kaynak haritaları için sınırlı içerik denetimi vardır.
- WASM, Python kaynak ve PYC, ELF, Mach-O, PE, .NET, Apple plist, JVM class, SQLite, Safetensors, GGUF, DEX, IL2CPP, ZIP, APK, BEAM, EVM, PCAP, PTX ve UF2 için formats komutu biçim ipuçlarını raporlar. Başlık tanıma ve uzantı tahmini ayrı etiketlenir. inspect ayrıca [biçime özel kontrolleri](src/structure.ts) çalıştırır. denyFormats dağıtım kuralı sınıflandırılmış biçimleri engelleyebilir. WASM hata ayıklama üstverisi ve SafeTensors __metadata__ alanı temizlenebilir. ZIP için üye seçimi, SQLite için tablo ve sütun seçimi yapılabilir. Tüm biçimlerde tam ayrıştırma ve yeniden yazma yoktur. test/formats.test.mjs örnek başlıklar, yanlış uzantı ve ASAR içi okumayı sınar.

## Ajan araçları

[BLA sunucusunda](https://github.com/qybaihe/bla/blob/37dddd421091399f88604660711e1c55ea304580/src/mcp/server.ts) 31 araç kaydı var. Aşağıdaki adlarda ortak bla_ öneki çıkarıldı. IFLA yerel stdio üzerinden 25 temel araç sunar. İmzalı çıktı ile 4, önceki sürüm ve deney diziniyle birer ek araç etkinleşir. Sayı eşitliği birebir işlev eşitliğini göstermez. Eşleme işlev düzeyindedir. test/mcp.test.mjs ve test/core.test.mjs protokol ve yapılandırma testlerini içerir.

| BLA araçları | IFLA durumu |
|---|---|
| harden, discover, defend, protect | discover, preview ve build ile kısmi işlev karşılığı |
| audit, inspect_release, lint, lint_plaintext_secrets | inspect, lint, SARIF ve plaintext-secret bulgusu ile kısmi karşılık |
| verify, lint_integrity_coverage | İmza, imzalı ve gözlenen envanter farkları, dosya ve bayt kapsamı |
| lint_lanes, lint_seal, lint_wasm_params, lint_panel_derive, lint_js_aes_unwrap, lint_js_wasm_hydrate_dump, lint_wasm_xor_mask_sidecar, lint_wasm_seal_xor_known_plaintext | IFLA alternatif olarak WASM arayüzlerini çalıştırmadan inceler, yan dosyaları ve denetlenemeyen içeriği raporlar. BLA'ya özel denetimler eksik |
| init, doctor, run_lookup | init ve doctor politika dosyası ile Node ortamını kapsıyor. Üç istemci için proje yapılandırması ve oturum içi run_lookup var |
| benchmark, rea_drift, polymorph_report, redteam_report | Yerel Electron kıyaslaması ve ham JSON sonuçları var. Sınırlı yerel LLM deneyi var. Tutarlılık kontrolü, JSON ve Markdown raporu var. Açık uçlu ajan direnci ölçülmedi |
| weave_plan, verify_weave, encrypt_strings, bind_scope, lint_bind_scope, emit_headers | Plan ve çıktı farkı, sürüm karşılaştırma, web politikası incelemesi ve sunucuya özel işaret denetimi var. Aynı dönüşümler uygulanmıyor |

[BLA CLI](https://github.com/qybaihe/bla/blob/37dddd421091399f88604660711e1c55ea304580/src/cli.ts) karşılaştırmasında IFLA agent-install, agent-update ve agent-remove komutları Codex, Claude Code ve VS Code proje dosyalarını destekler. Paylaşılan ayar dosyalarını otomatik düzenlemez. IFLA update komutu imzalı uygulama sürümlerini kurar. [Paketleyici kodu](https://github.com/qybaihe/bla/blob/37dddd421091399f88604660711e1c55ea304580/src/bundler/index.ts) ve [kurtarma kodu](https://github.com/qybaihe/bla/blob/37dddd421091399f88604660711e1c55ea304580/src/engine/harden-apply.ts) da karşılaştırmaya dahildir.

MCP araçları salt okunur çalışır. Paket üretimi ve geri yükleme yerel CLI üzerinden yapılır.

Yeni karşılıkların kabul testleri [dönüştürme](test/transform.test.mjs), [süreç içi denetim](test/guard.test.mjs) ve [rapor, kurtarma ve MCP](test/reports.test.mjs) dosyalarındadır. Kayıtlı deney sonuçları yeni özelliklerin etkisini ölçmez. Koruma hedefi paket dışına çıkarılan bilgi ve doğrulanabilir bütünlüktür. İstemci kodunun okunamayacağı varsayılmaz.
