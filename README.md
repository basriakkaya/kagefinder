<div align="center">

<img src="web/logo.webp" alt="KageFinder logosu" width="180">

# KageFinder

**Alt alan adı keşfi, varlık envanteri ve bug bounty keşif paneli.**
Docker içinde çalışır, tek komutla kurulur, arayüzü Türkçe ve İngilizcedir.

[English](README.en.md) · [Kurulum](#kurulum) · [Ne yapar](#ne-yapar) · [Bağımlılıklar](#bağımlılıklar) · [API anahtarları](#api-anahtarları)

</div>

![KageFinder genel bakış ekranı: keşif hattı, öncelikli hedefler ve son değişiklikler](docs/overview-tr.webp)

KageFinder, bir kök alan adından başlayıp o alan adına ait alt alan adlarını (subdomain), canlı servisleri ve değişiklikleri tek panelde toplar. Yirmiden fazla keşif adımını sırayla çalıştırır, sonuçları birleştirir, hangi kaynağın ne bulduğunu gösterir ve yeni bir host ya da durum değişikliği gördüğünde Telegram veya Discord üzerinden haber verir.

> **Yalnızca test etme izniniz olan sistemlerde kullanın.** Keşif ve istekler, projeye eklediğiniz kök alan adlarının altıyla sınırlı kalır. Otomatik WAF atlatma, erişim kontrolünü aşmaya yönelik deneme ve kimlik bilgisi toplama bu projenin kapsamı dışındadır.

Proje işinize yaradıysa depoya ⭐ vermeniz başkalarının da bulmasını kolaylaştırır.

## Kurulum

Gereken tek şey [Docker](https://docs.docker.com/get-docker/) ve Git'tir. Go, Chromium ve keşif araçlarının hepsi imajın içinde kurulur.

**Windows**

```bat
git clone https://github.com/basriakkaya/kagefinder
cd kagefinder
kagefinder start
```

PowerShell kullanıyorsanız `.\kagefinder start` yazın. İsterseniz klasördeki `start.cmd` dosyasına çift tıklamanız da yeterlidir.

**Linux ve macOS**

```sh
git clone https://github.com/basriakkaya/kagefinder
cd kagefinder
sh kagefinder.sh start
```

Komut imajı derler, paneli başlatır ve adresini yazar. İlk derleme araçları ve kelime listelerini indirip derlediği için uzun sürer; sonraki başlatmalar önbellekten gelir. Panel yalnızca `127.0.0.1` üzerinde açılır, dışarıdan erişilemez.

| Komut | Ne yapar |
| --- | --- |
| `start` | Derler, başlatır ve paneli açar |
| `stop` | Verileri koruyarak durdurur |
| `restart` | Yeniden başlatır |
| `status` | Servis durumunu gösterir |
| `logs` | Son 100 log satırını gösterir |
| `open` | Paneli açar (Linux ve macOS'ta adresini yazar) |
| `update` | Depodaki son sürümü çeker ve yeniden başlatır |

Yeni sürüm olup olmadığını panelde **Ayarlar → Güncelleme** bölümünden de görebilirsiniz.

<details>
<summary>Docker bir WSL dağıtımının içinde çalışıyorsa (Docker Desktop yoksa)</summary>

`kagefinder.cmd` dosyasının yanına `kagefinder.local.cmd` adında bir dosya açıp dağıtımın adını yazın:

```bat
set "KAGEFINDER_WSL=Ubuntu"
```

Bu dosya kişisel ayardır ve depoya eklenmez.
</details>

### İlk kullanım

1. **Yeni proje** deyip test etme izniniz olan kök alan adını yazın (örnek: `example.com`).
2. **Kapsam** sayfasında hangi adımların çalışacağını seçin. Hedefe istek gönderen adımlar "Aktif" etiketiyle işaretlidir.
3. **Taramayı başlat** deyin. Adımlar sırayla çalışır, sonuçlar geldikçe ekrana düşer.
4. Daha fazla sonuç için **Ayarlar** bölümünden [API anahtarlarınızı](#api-anahtarları) ekleyin.

## Ne yapar

![Servis listesi ve bir servisin ayrıntısı: durum kodu, ekran görüntüsü, öncelik gerekçeleri](docs/services-tr.webp)

### Alt alan adı keşfi

| Aşama | Adımlar |
| --- | --- |
| Pasif kaynaklar | Subfinder (sağlayıcı anahtarlarıyla), assetfinder, Findomain, Amass (pasif kip), crt.sh ve CertSpotter sertifika kayıtları, GitHub kod araması, arşiv URL'leri (gau), ağ blokları (asnmap), RDAP |
| Türetme | Özyinelemeli keşif, alterx ile ad türetme, **bulunan adlardan kelime öğrenme** (`api-eu-1` → `api-eu-2`), alt bölgelerde çok seviyeli deneme |
| Kaba kuvvet | Üç kademe: gömülü temel liste, 110.000 kelimelik geniş liste (dnsx), yaklaşık 3 milyon kelimelik çok geniş liste (puredns + massdns). Kendi listelerinizi panelden ekleyebilirsiniz; yinelenen kelimeler ayıklanır |
| DNS'ten türeyen | NS, MX, TXT/SPF ve CNAME kayıtlarındaki adlar, komşu adreslerde ters DNS, CSP başlığındaki adlar |
| Wildcard denetimi | Wildcard DNS yanıtı veren bölgelerde türetme yapılmaz; yalnızca gerçekten çözülen adlar tutulur |

### Canlı gözlem

- **DNS ve HTTP:** dnsx ile çözümleme, httpx ile durum kodu, başlık, sunucu, yönlendirme ve teknoloji tespiti. HTTP ve HTTPS ayrı servis olarak tutulur.
- **Ekran görüntüsü:** her servis için Chromium ile alınır, galeri olarak gezilir.
- **Port taraması:** naabu ile, proje başına açılır.
- **Sertifika adları:** tlsx ile canlı servislerin sertifikasındaki adlar okunur.
- **Gezinme:** katana ile bağlantılar, betikler, `robots.txt` ve site haritası izlenir; JS dosyalarından API yolları çıkarılır.
- **Sanal host keşfi:** DNS'te görünmeyen adlar canlı IP adreslerine Host başlığıyla denenir (isteğe bağlı).

### İzleme ve önceliklendirme

- **Tam tarama ve hafif tur:** tam taramalar arasında, 30 dakikadan 6 saate kadar seçilen aralıkla yalnızca pasif kaynaklar, sertifika kayıtları ve DNS yoklanır. Yeni host görülürse yalnız o gözlenir.
- **Bildirim:** yeni host, yeni servis, durum değişikliği (örnek: 403 → 200) ve yeni sertifika adı Telegram veya Discord'a tek özet olarak gider.
- **Sahipsiz CNAME tespiti:** CNAME'i artık var olmayan bir bulut kaynağına giden hostlar (subdomain takeover adayı) bulgu olarak işaretlenir.
- **Öncelik puanı:** yeni görülen, durumu değişen, giriş sayfası ya da alışılmadık port barındıran servisler öne çıkar.
- **Kaynak verimi:** her kaynağın kaç host getirdiği ve kaçını yalnızca onun bulduğu gösterilir.
- **Aday kökler:** sertifikalarda kapsam içi adlarla birlikte görülen başka kök alan adları listelenir; siz onaylamadıkça taranmaz.

### Diğer

- JS ve OpenAPI dosyalarından yol şablonları, kural tabanlı ve maskeli sır taraması
- CSV içe ve dışa aktarma, birden fazla proje, komut paleti (Ctrl+K)
- İki tema (siyah ve yeşil), Türkçe ve İngilizce arayüz

## Bağımlılıklar

Kullanıcının kurması gerekenler:

| Bağımlılık | Sürüm | Not |
| --- | --- | --- |
| [Docker Engine](https://docs.docker.com/engine/) veya Docker Desktop | güncel | Compose v2 eklentisiyle (`docker compose`) |
| [Git](https://git-scm.com/) | herhangi | Depoyu indirmek ve `update` için |
| Bellek | en az 4 GB boş | Konteyner sınırı 4 GB'dir |
| Disk | birkaç GB | İmaj, kelime listeleri ve derleme önbelleği |

İmajın içine kendiliğinden kurulanlar:

| Araç | Sürüm | Görev |
| --- | --- | --- |
| [subfinder](https://github.com/projectdiscovery/subfinder) | 2.17.0 | Pasif alt alan adı keşfi |
| [dnsx](https://github.com/projectdiscovery/dnsx) | 1.3.1 | DNS çözümleme ve kayıt okuma |
| [httpx](https://github.com/projectdiscovery/httpx) | 1.13.0 | HTTP gözlemi ve ekran görüntüsü |
| [alterx](https://github.com/projectdiscovery/alterx) | 0.1.0 | Ad türetme |
| [tlsx](https://github.com/projectdiscovery/tlsx) | 1.5.1 | Sertifika adları |
| [katana](https://github.com/projectdiscovery/katana) | 1.9.0 | Gezinme |
| [naabu](https://github.com/projectdiscovery/naabu) | 2.8.0 | Port taraması |
| [asnmap](https://github.com/projectdiscovery/asnmap) | 1.2.0 | Ağ blokları |
| [amass](https://github.com/owasp-amass/amass) | 4.2.0 | Ek pasif kaynaklar |
| [findomain](https://github.com/Findomain/Findomain) | 10.0.1 | Pasif alt alan adı keşfi |
| [assetfinder](https://github.com/tomnomnom/assetfinder) | 0.1.1 | Pasif alt alan adı keşfi |
| [gau](https://github.com/lc/gau) | 2.2.4 | Arşiv URL'leri |
| [github-subdomains](https://github.com/gwen001/github-subdomains) | 1.2.2 | GitHub kod araması |
| [puredns](https://github.com/d3mondev/puredns) | 2.1.1 | Çok geniş kaba kuvvet |
| [massdns](https://github.com/blechschmidt/massdns) | 1.1.0 | puredns'in çözücüsü |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | Debian paketi | Teknoloji tespiti |
| Chromium | Debian paketi | Ekran görüntüsü |

Kelime listeleri ve çözücüler: [SecLists](https://github.com/danielmiessler/SecLists), [n0kovo_subdomains](https://github.com/n0kovo/n0kovo_subdomains), [trickest/resolvers](https://github.com/trickest/resolvers).

Panelin kendisi Go standart kitaplığıyla yazılmıştır; Go modül bağımlılığı ve arayüzde dış kaynak (CDN, çerçeve) yoktur. Bir araç derlenemez ya da bir liste indirilemezse imaj yine oluşur; panel o adımı "Kurulu değil" olarak gösterir.

## API anahtarları

Anahtarsız da çalışır, ancak pasif keşfin en büyük artışı anahtarlı kaynaklardan gelir. Anahtarlar **Ayarlar → Sağlayıcı anahtarları** bölümünden girilir, yalnızca sizin bilgisayarınızda saklanır ve arayüze geri gönderilmez.

| Anahtar | Ne açar |
| --- | --- |
| GitHub belirteci | GitHub kod araması ve Subfinder'ın GitHub kaynağı |
| ProjectDiscovery (PDCP) anahtarı | Chaos veri kümesi ve asnmap |
| Subfinder sağlayıcıları | SecurityTrails, Censys, Shodan, VirusTotal, BinaryEdge ve diğerleri |
| Telegram bot belirteci veya Discord webhook adresi | Bildirimler |

## Güvenlik

- Panel yalnızca `127.0.0.1` üzerinde dinler; başka bir alan adı üzerinden gelen istekler ve site dışı POST'lar reddedilir.
- Konteyner salt okunur kök dosya sistemi, yetkisiz kullanıcı ve bütün yetenekler düşürülmüş olarak çalışır.
- Bulunan sırlar maskelenerek gösterilir; ham değer loglara ve dışa aktarımlara yazılmaz.
- Veriler `kagefinder_state` adlı Docker biriminde tutulur; `stop` ve `update` verileri silmez.

## Yapı

```
cmd/kagefinder     giriş noktası
internal/app       veri modeli, kayıt, keşif hattı, araç sarmalayıcıları, API
  pipeline.go      adım listesi (registry) ve ortak yürütücü
  sources.go       dış araç sarmalayıcıları
  discover.go      kelime öğrenme, DNS madenciliği, CertSpotter, takeover, sanal host
  wordlists.go     kelime listesi katmanları
web                gömülü arayüz (index.html, app.css, app.js, i18n.js, theme.js)
scripts/kf.sh      Compose komutları
```

Yeni bir keşif aracı eklemek için `sources.go` içine sarmalayıcı yazılır ve `pipeline.go` içindeki `registry` listesine bir satır eklenir. Arayüz metinleri `web/i18n.js` içinde iki dilde tutulur. Eksik çeviri ya da eksik adım-araç eşlemesi derleme sırasındaki testte yakalanır.

## Katkı ve iletişim

Hata bildirimi ve öneriler için [issue açabilir](https://github.com/basriakkaya/kagefinder/issues) ya da `basriakkaya@pm.me` adresine yazabilirsiniz. Diğer projeler: [kageterm.com](https://kageterm.com) ve [kageai.tech](https://kageai.tech).

## Lisans

[PolyForm Noncommercial 1.0.0](LICENSE.md). Kişisel kullanım, araştırma, eğitim ve ticari olmayan her amaç için kaynak kodu serbestçe kullanılabilir, değiştirilebilir ve dağıtılabilir. Ticari kullanım için izin gerekir.

İmaja kurulan üçüncü taraf araçlar kendi lisanslarına tabidir.
