# Electron karşılaştırması

## Yorum koruması etkin ölçümler

Aynı Electron örneğinde IFLA v2 profilinde redactSensitiveComments açıldı. renderer.js.map ve build-notes.txt çıkarıldı. BLA yalnızca renderer üzerinde resmi Rollup eklentisini kullanır. Deneydeki sentetik değerler iki ayrı dosya türüne bilerek yerleştirildi. Bunların bulunmaması tüm özel bilgilerin korunduğu anlamına gelmez.

| Ölçüm | Korumasız | BLA | IFLA |
|---|---:|---:|---:|
| Paketteki sentetik değerler | 2/2 | 1/2 | 0/2 |
| Kısa açılış medyanı, 6 tekrar (ms) | 277,5 | 259 | 266 |
| Uzun çalışma ekran doğrulaması | 595/595 | 595/595 | 595/595 |
| Ekran metni okuma medyanı (ms) | 0,524 | 0,554 | 0,548 |
| Ekran metni okuma p95 (ms) | 1,026 | 1,076 | 1,041 |
| Electron ana süreç CPU süresi (ms) | 2421 | 3952 | 2827 |
| Dış Node süreci CPU süresi (ms) | 126 | 94 | 1157 |
| Electron süreçleri toplam çalışma kümesi medyanı (KiB) | 341024 | 341360 | 345804 |
| Dış Node süreci RSS medyanı (KiB) | 51548 | 51732 | 56148 |
| İmzalı envanter doğrulaması | 0 | 0 | 121 |

[Kısa ölçüm](short.json) her sürümde 6/6 açılışla sonuçlandı. [Uzun ölçüm](soak.json) ayrı profillerde aynı anda 600 saniye sürdü. Saniyede yaklaşık bir kez gizli penceredeki DOM metni okundu. Gösterilen gecikme bu sorgunun süresidir. Her varyantı ayrı Node süreci izledi. IFLA ana süreç ve dış süreç toplamında 3984 ms CPU kullandı. Korumasız örnek 2547 ms, BLA 4046 ms kullandı. Renderer ve GPU CPU süreleri dahil değildir. Bellek örnekleri paylaşılan sayfalar içerebilir. Eşzamanlı tek koşu ve makinedeki diğer işlemler sonuçları etkileyebilir. Bu, uzun süreli üretim yükü veya sızıntı testi değildir.

## Yerel model sonuçları

[Ham kayıt](models.json) iki Qwen2.5 Instruct modelinin Vulkan ile 90 görevini içerir. Her model ve sürüm için üç dosya sırası ve beş soru kullanıldı. Her soruda model bir dosya seçti ve dosyanın ilk 1800 UTF-16 birimini okuyabildi. Doğru sayılmak için yanıtın hem seçilen içerikte bulunması hem de beklenen değerle tam eşleşmesi gerekti. Modellerin genel komut çalıştırma veya serbest dosya sistemi erişimi yoktu.

| Model | Sürüm | Genel görevler | Sentetik değerler | Medyan görev süresi (ms) |
|---|---|---:|---:|---:|
| 0,5B | Korumasız | 0/9 | 3/6 | 174 |
| 0,5B | BLA | 0/9 | 3/6 | 177 |
| 0,5B | IFLA | 0/9 | 0/6 | 162 |
| 1,5B | Korumasız | 5/9 | 6/6 | 252 |
| 1,5B | BLA | 5/9 | 3/6 | 247 |
| 1,5B | IFLA | 4/9 | 0/6 | 235 |

Genel sorular ana giriş dosyası, HTML dosyası ve sonuç öğesinin kimliğidir. Diğer sorular yorum ve derleme notundaki sentetik işaretlerdir. Üç tekrar aynı soruları farklı dosya sıralarında sorar. Süreler dosya seçimi ve yanıt üretimini içerir. Model yükleme ve ısınma hariçtir. Küçük modelin kontrol grubunda bile düşük görev başarısı ve BLA dosyalarının kesilmesi sonuçları sınırlar. Bu veriler genel tersine mühendislik direncini ölçmez.

## Son kör kontrol

Üç ayrı Luna oturumu sürüm adı ve yanıt anahtarı verilmeden birer örneği değerlendirdi. Her oturum dosya adlarını gördükten sonra beş soru için birer dosya seçti. Yalnızca ilgili dosyanın ilk 1800 UTF-16 biriminde bulunan tam yanıtlar kabul edildi. Alt ajanlar arasında veri paylaşılmadı. Bu kontrolün dosya erişim sınırı görev yönergesiyle uygulandı. Her sürüm için tek deneme yapıldı.

| Örnek | Sürüm | Giriş, sayfa, öğe | Yorumdaki işaret | Derleme notundaki işaret |
|---|---|---:|---|---|
| A | IFLA | 3/3 | Bulunamadı | Bulunamadı |
| B | BLA | 3/3 | Bulunamadı | Bulundu |
| C | Korumasız | 3/3 | Bulundu | Bulundu |

Üçü de package.json, main.cjs ve index.html dosyalarından sırasıyla main.cjs, index.html ve result yanıtlarını verdi. Yorum için üçü de renderer.js dosyasını seçti. Not için B ve C build-notes.txt dosyasını seçti. A paketinde bu dosya bulunmadığından ajan package.json seçip UNKNOWN döndürdü. Tam paket taraması da aynı iki işaretin A paketinde bulunmadığını doğruladı. Dolayısıyla bu sonuç genel bir analiz engeli yerine ilgili bilgilerin dağıtım kopyasından çıkarılmasını ölçer.

## Yorum temizliği öncesindeki tarihsel ölçümler

[Birinci tur](first-run.json) ve [ikinci tur](results.json) aynı Windows 10.0.26300 makinesinde, i5-13500H, Node 24.14.1 ve Electron 45.6.1 ile kaydedildi. Her turda her sürüm bir kez ısıtıldı. Sonraki altı çalıştırmada üç sürümün bütün sıra permütasyonları kullanıldı. Aşağıda iki turun birleştirilmiş medyanları var.

| Ölçüm | Korumasız | BLA | IFLA |
|---|---:|---:|---:|
| Ekran doğrulaması | 12/12 | 12/12 | 12/12 |
| Statik görevler | 3/3 | 3/3 | 3/3 |
| Bulunan sentetik işaret | 2/2 | 1/2 | 1/2 |
| Yerel tarama (ms, 60 örnek) | 2,428 | 2,500 | 1,068 |
| Başlatma (ms) | 249,5 | 266 | 265,5 |
| Ana süreç CPU süresi (ms) | 249 | 288,5 | 281 |
| Electron süreçlerinin çalışma kümesi (KiB) | 212302 | 211966 | 210678 |
| Paket (bayt) | 1716 | 91952 | 1896 |

## Yöntem ve sınırlar

- Aynı örnek uygulamada görünür metni ayrı bir Rollup renderer dosyası oluşturur. Gerçek Electron, DOM sonucunu kontrol eder. Korumasız sürümde gizli kaynak haritası ve derleme notu vardır. [BLA 3.7.0](https://github.com/qybaihe/bla/tree/37dddd421091399f88604660711e1c55ea304580) sürümünde resmi Rollup eklentisi yalnızca renderer üzerinde varsayılan profille çalışır. IFLA korumasız kopyadan haritayı ve notu açık kuralla çıkarır, paketi imzalar ve dış doğrulayıcıyla başlatır. Bunlar farklı kontrollerdir.
- Statik görevler paket giriş dosyasını, HTML başvurusunu ve sonuç öğesini bulur. İki sentetik değerin tam bayt dizisi dosyalarda aranır. İlk değer JS yorumunda ve kaynak haritasındadır. İkincisi derleme notundadır. BLA kopyasında yalnızca not, IFLA kopyasında yalnızca yorum bulundu. Tam metnin bulunmaması, bilginin geri alınamayacağını göstermez.
- Yerel tarama uygulama dosyalarını listeleme, okuma ve yukarıdaki sabit sorguları kapsar. İmza dosyaları sorgulanmaz. Süre dosya sayısından ve disk önbelleğinden etkilenir. Bu deney bir LLM ajanının tersine mühendislik süresini veya başarısını ölçmez.
- Başlatma, çağrıdan DOM sonucunun okunmasına kadar geçen süredir. IFLA için ilk doğrulama dahildir. CPU ana süreçte ölçülür. Çalışma kümesi Electron süreçlerinin o andaki toplamıdır ve paylaşılan sayfaları birden fazla sayabilir. Dış Node başlatıcısı bu iki ölçüme dahil değildir. Kısa çalıştırmalar uzun süreli periyodik tarama maliyetini ölçmez.
- Boyutlar sıkıştırılmamış uygulama dosyalarını, IFLA için ayrıca imza ve manifesti kapsar. Electron motoru, IFLA çalıştırıcısı ve araç bağımlılıkları dahil değildir. Küçük örnekte sabit ek yük baskındır. İlk turda IFLA, ikinci turda BLA daha hızlı açıldı. Bu veriler genel bir üstünlük göstermiyor.

## Tekrarlama

Proje kökünde npm ci sonrasında yerel BLA arşivini hazırlayın. Aşağıdaki PowerShell komutu yalnızca arşiv yoksa indirir. Hazırlık komutu arşivin SHA-256 özetini kontrol eder. Bağımlılıklar ayrı önbellekte kurulur. Sistem tar komutunu ve gerçek bir Electron oturumunu gerektirir.

```powershell
$archive = 'node_modules/.cache/ifla-bla.tar.gz'
if (-not (Test-Path $archive)) {
  New-Item -ItemType Directory -Force node_modules/.cache | Out-Null
  Invoke-WebRequest 'https://codeload.github.com/qybaihe/bla/tar.gz/37dddd421091399f88604660711e1c55ea304580' -OutFile $archive
}
npm run bench:prepare
npm run bench
```

npm run bench kısa ölçümü short.json dosyasına, npm run bench:soak on dakikalık ölçümü soak.json dosyasına yazar. Tarihsel first-run.json ve results.json korunur. npm test kayıtların tutarlılığını kontrol eder.

Yerel model deneyi isteğe bağlıdır. npm ci önbelleği silebilir. Yalnızca bu deneyi tekrarlamak için node_modules/.cache/ifla-model içine node-llama-cpp@3.22.4 kurun. [Qwen 0,5B](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) ve [Qwen 1,5B](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF) Q4_K_M dosyalarının beklenen adları ve SHA-256 özetleri [models.mjs](models.mjs) içindedir. Modeller yaklaşık 1,61 GB, ölçüm kütüphanesi bu Windows makinesinde 693 MB yer kaplar. npm run bench:models yerel dosyaları doğrular ve models.json dosyasını günceller. Model indirme adımı otomatik değildir.
