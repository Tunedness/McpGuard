# McpGuard — uygulama durumu

Bu dosya kullanıcı için değil, **işi devralan kişi** için yazılır. README ürünü
anlatır; burası her fazın ne yaptığını, hangi dikişi sonraki faza bıraktığını ve
o faz sırasında ortaya çıkan çelişkileri tutar.

---

## Nerede kaldık

**v0.2.0 sürümlendi, publish bekliyor.** `changeset version` 2026-11-28'de koşuldu: P1 planının ve
kapanış/sağlamlık planının 15 changeset'i beş paketi (`@tunedness/mcpguard`,
`@tunedness/mcpguard-core|detect|ruleset|proxy`) 0.2.0'a taşıdı. Ardından elle: beş `*_VERSION` sabiti
0.2.0'a, `packages/ruleset/index.json` `engineRange`'i `^0.1.0` → `^0.2.0`'a, ve o anki motoru hedefleyen
test fixture'larının `engineRange`'i `^0.2.0`'a çekildi (motor 0.x'te minor'u uyumluluk çizgisi sayar). Release kapısında Linux'ta çıkan sinyal düzeltmesi (`b39af93`) yayımlanmamış 0.2.0'a CLI CHANGELOG'unda elle eklendi.
Yayın `release.yml`'in `publish` adımıdır ve `npm` environment'ı ile `NPM_TOKEN` secret'ını ister. Hiçbir
sürüm henüz npm'de yok; 0.1.0 ve 0.1.1 girdileri CHANGELOG'da yayımlanmamış ara sürümler olarak duruyor.

**Faz 29 (audit zinciri süreçler arasında sürer) bitti:** `wrap` ve `serve` açılışta log'un son kaydından devam
eder; devam ettirilemeyen son satırda `EXIT.integrity` ile durur (bölüm aşağıda). Bu, `.changeset/audit-chain-continuity.md`
ile `patch` olarak not edildi.

**Faz 30 (`wrap` stdin EOF'ta kapanır) bitti:** istemci stdin'i kapatınca `wrap` artık çıkıyor, çocuğu da kapatıyor;
upstream kendiliğinden ölürse `wrap` de 70 ile çıkıyor (bölüm aşağıda). `.changeset/wrap-stdin-eof.md` ile `patch`.

**Kapanış ve sağlamlık planı (v0.2.0 sonrası, Faz 02–06) bitti:** tek yazar kilidi ve süreç başına audit yolu,
`wrap`'in sinyalde temiz kapanışı, yarıda kesilen `tools/call`'ın audit'e yazılması, gateway'in istek URL'ini
`Host`'tan kurmaması ve bir testin zaman aşımı payı (bölüm "Kapanış ve sağlamlık planı" aşağıda). Faz 02
(`audit.path` varsayılanı, ortak yolda ret) ve Faz 04 (core'da `call_interrupted`) `minor` changeset taşır. Faz 03'ün
sinyal davranışı için henüz changeset yok; v0.2.x sürümünden önce bir `patch` notu eklenmeli. Faz 29 ve 30 bölümlerinin
"eşzamanlı yazar", "SIGINT/SIGTERM", "serve son checkpoint" ve "yarıda kesilen çağrı" notları bu planla kapandı.

Faz 13, 17 ve 20 yalnız `.ssot` fazlarıydı (ADR-010, ADR-011, ADR-012; kod yok), bu yüzden bu dosyada
bölümleri yok; kararlar `../.ssot/ADR.md`'de. Faz 24 yalnız doküman: README, paket README'leri, bu dosya
ve `v0-2-0-p1` changeset'i; koda, teste ve CI'a dokunmadı.

Ürün durumu: Faz 0–10 ve 12 bitti; Faz 11 (HTTP gateway)
bilinçle P1'e bırakıldı ve çekirdeği Faz 18'de geldi. `mcpguard wrap -- <sunucu>` gerçek MCP protokolüyle
doğrulanmış tam korumalı proxy: deterministik injection taraması (700 öğelik
korpusta %100 recall / %0 FP, in-sample), PII maskeleme, erişim denetimi,
manifest sabitleme, hash zincirli audit, opsiyonel OTLP telemetri. Son kayıtlı
test sayısı 1572 geçti, 3 atlandı (Faz 24'te `npx vitest run --coverage.enabled=false`; 73 dosya).

**P1 doğruluk düzeltmeleri (Faz 14) bitti.** v0.1.0'da anlatılıp çalışmayan
dört davranış artık çalışıyor ve testle kilitli: audit parmak izi ham metnin
HMAC'i, korelasyon anahtarı (`pii.correlation_key_env`) maskeye bağlı, kimlik
merdiveni (`--identity` / `MCPGUARD_IDENTITY` / `clientInfo.name`) erişim
kararında ve kayıtta, `checkpoint_to: syslog` açılışta hata. Test sayısı 627.

**Manifest kapısı (Faz 15) bağlandı.** `tools/list` artık `guardlock.json` ile
karşılaştırılıyor: ilk temasta pinleme (TOFU), sonra `on_mismatch: halt|flag`,
`on_first_use: require`, araç açıklamalarının taranıp bulguların kilide yazılması
ve `mcpguard lock --diff|--accept`. Rug-pull koruması artık anlatıldığı gibi
çalışıyor; ayrıntı aşağıdaki Faz 15 bölümünde.

**`wrap`'in P0 boşlukları (Faz 25) kapandı.** Üç boşluğun üçü de koşturularak
doğrulandı ve üçü de doğru çıktı: `wrap` yalnız legacy era'yı sunuyordu, upstream
sunucuya istemcinin capability'leri hiç gitmiyordu, kombinasyon kuralları
proxy'ye bağlı değildi. Üçü de düzeltildi ve testle kilitli; ayrıntı aşağıdaki
Faz 25 bölümünde.

**Ruleset digest'i lexicon'ları kapsıyor (Faz 26).** Digest yalnız kuralları
özetliyordu; lexicon'lar skoru değiştirdiği halde digest'e girmiyordu, yani aynı
digest'li iki ruleset farklı karar verebiliyordu (ADR-009 madde 2). Düzeltildi ve
testle kilitli; ayrıntı aşağıdaki Faz 26 bölümünde.

**Sağlık profili (Faz 21) geldi.** `pii.profile: health` beş tanıyıcı ekliyor
(`health_ref`, `health_date`, `gs1_serial`, `ssn_us`, `mbi_us`); `icd10` ve `atc` yalnız
`pii.recognizers` içinde adıyla açılıyor. Profil kapalıyken çıktı bayt-birebir eski;
bilinmeyen tanıyıcı id'si artık politika yüklenirken hata. Anahtar sözcükler
`@tunedness/mcpguard-ruleset/pii/` altında veri ve ayrı `piiDigest`'te; `bench/phi/`
korpusu ADR-012 kapısını CI'da zorluyor. Ayrıntı aşağıdaki Faz 21 bölümünde.

**Telemetri (Faz 23) tamam.** İstekteki W3C `traceparent` (`_meta.traceparent`, HTTP'de başlık)
OTLP log kaydının `traceId`/`spanId` alanlarına yazılıyor, böylece McpGuard ve AgentFuse olayları tek trace'te
birleşiyor; geçersiz değer yok sayılıyor. `checkpoint_to: syslog` artık açılışta reddedilmiyor: RFC 5424
satırı UDP, TCP ya da unix stream soketine gidiyor. Hedef zorunlu (örtük varsayılan yok). Teslim garantisi
taşımaya göre değişiyor: UDP garanti vermez, denetim için `tcp://` ya da `unix://` kullanılır. Hiçbir hata
sessiz geçmez: stderr'e ve `security_event`'e yazılır. Ayrıntı aşağıdaki Faz 23 bölümünde.

**Korumalı HTTP gateway çekirdeği (Faz 18) bitti, çoklu upstream (Faz 19) geldi.**
`mcpguard serve` her upstream için `wrap`'in üç kapısını (`tools/call`, `resources/read`, `tools/list`) aynı
`runtime.ts` koduyla HTTP üzerinden sunuyor; iki era'yı da (legacy session'lı,
modern session'sız) çeviri yapmadan ayrı bacaklar olarak taşıyor. Gelen oturum
ADR-006 merdiveniyle çözülüyor, kimlik bearer token'dan geliyor, loopback
varsayılan. Spike sonuçları ve sınırlar aşağıdaki Faz 18 bölümünde. Faz 19 ile tek
Guard birden çok sunucunun önünde duruyor: her sunucu kendi yolunda (`/mcp/<ad>`),
kendi kapılarıyla, kendi `guardlock.json` girdisi ve bağlantı havuzuyla; ayrıntı
aşağıdaki Faz 19 bölümünde.

Sıradaki iş:

1. **Sürüm ve yayın düğmesi** — kullanıcının. Adlar kararlı (`@tunedness/mcpguard` +
   `@tunedness/mcpguard-*`). Sıra: `npm run version` (beş bekleyen changeset'i 0.2.0'a çevirir,
   CHANGELOG'ları yazar; `*_VERSION` sabitleri ve iç bağımlılık aralıkları manifest'lerle eşit
   kalmalı, `packaging.test.ts` bunu zorlar), `npm run pack:smoke`, sonra `release.yml`'in elle
   tetiklenen `publish` adımı. Hiçbiri bu fazda yapılmadı.
2. ~~P1 manifest bağlama~~ — Faz 15'te bitti.
3. Diğer P1'ler: ~~`serve`'ün çoklu upstream ve havuzu~~ (Faz 19'da bitti), ~~sağlık verisi tanıyıcıları~~ (Faz 21'de bitti), ~~Kademe 2
   SLM hakem~~ (Faz 22'de bitti; gemma4:12b ile ölçüldü, bkz. Faz 22), ~~checkpoint syslog sink'i, trace context yayımı~~ (Faz 23'te bitti).

Açık kalanlar (hepsi kullanıcı dokümanında "bilinçle olmayan" olarak yazılı): ADR-008'in taranmayan
yüzeyleri (`prompts/get`, `sampling/createMessage`, elicitation, spec dışı metotlar), OAuth/kimlik
federasyonu, mTLS, Control Plane, `serve`'de TLS, modern MRTR'nin gateway'den geçmemesi (Faz 18 V2) ve
`OtlpTelemetrySink`'in yalnız 32 kayıtta flush etmesi (Faz 23). Hakem varsayılanları tek model ve tek
makinede ölçüldü (Faz 22); PHI rakamları in-sample, holdout'ta 48/48 maskeleme (Faz 21).

Faz 24'te README'deki her rakam yeniden koşturulan komutlarla (`bench:injection`, `bench:latency`,
`bench:latency:http`, `bench:phi`) eşlendi; gecikme eğrisinin 32 KB'tan sonrası makineye bağlı çıktı ve
README bunu aralıklarla yazıyor. Eşleme ve elle koşturulan CLI örnekleri
`../.ssot/plans/2026-11-14-v0-1-to-p1/24-dokumanlar-v0-2-0.rapor.md`'de.

Ayrıntı için bkz. [Faz 12 — Devralan kişiye](#faz-12--dokümanlar-ve-v010-bitti).

---

## Faz 0 — `.ssot` düzeltmeleri (bitti, `4349f3a` @ `McpGuard.ssot`)

Çatı ADR-002 kapsam değiştiren koddan önce doküman güncellemesi şart koşuyor.
Araştırma dört varsayımı geçersiz kıldı, üç karar eksikti.

- **ADR-002 güncellendi — SDK.** Metin `@modelcontextprotocol/sdk` diyordu; o ad
  v1 monolitine ait. Taban `@modelcontextprotocol/{server,client,core}@2.0.0` —
  AgentFuse'da kurulu ve çalışır durumda, yani varsayım değil ölçüm. Karar iki
  noktada daraltıldı: iki era var ve arası **çevrilmez**; düşük seviyeli
  `Server` + `fallbackRequestHandler` geçirgenlik dikişi kullanılır.
- **ADR-004 güncellendi — audit hash'i.** "Ham içeriğin hash'i" düz `sha256`
  olarak okunursa düşük entropili içerikte **PII kehanetine** dönüşüyor: tek bir
  TC kimlik numarasından ibaret bir sonucun aday uzayı ~10⁹. Zincir hash'i düz
  kalır (zaten maskeli kaydı hash'liyor); kayıt içindeki ham içerik parmak izi
  `HMAC-SHA256(auditKey, ham)` olur; bulgu alıntıları maskeli metinden kesilir.
  Aynı yerde bir kısıt daha yazıldı: `wrap` modunda stdout ajanın JSON-RPC
  akışıdır, checkpoint oraya **yazılamaz**.
- **ADR-006 eklendi — oturum kimliği ve zincirleme.** AgentFuse sözleşmenin
  okuma tarafını yapıyor, enjeksiyon tarafını McpGuard'a bırakıyor ve bu bizim
  kayıtlarımızda yazmıyordu. Artık yazıyor.
- **ADR-007 eklendi — telemetri.** El yazması OTLP, `@opentelemetry/*` ağaca
  girmez, varsayılan kapalı, `security_event` bu aracın olay tipi.
- **ADR-008 eklendi — tarama yüzeyi.** Üç kapı (`tools/call` sonucu,
  `resources/read` içeriği, `tools/list` manifesti) ve **neyin taranmadığı**:
  `prompts/get` ve `sampling/createMessage` v0.1.0'da bilinçli olarak dışarıda.
- **ADR-009 eklendi — tam sayı aritmetiği.** AgentFuse modeli olduğu için CI
  kapısına 0,02 recall toleransı koymak zorunda kaldı. Kademe 1'de model yok;
  o yüzden skor yolu tam sayıdır, verdict her platformda bayt-birebir aynıdır ve
  kapıda **tolerans yoktur**. Aynı kayıtta dördüncü madde: **motor içeriğe kendi
  cümlesini yazmaz** — araç sonucuna "⚠️ şüpheli içerik" eklemek, modelin
  okuyacağı bir talimatı araç sonucuna koymaktır, yani savunulan vektörün ta
  kendisi.
- **PRD §5'e iki ek.** Araç açıklamaları TOFU anında taranır (manifest
  sabitleme *değişimi* yakalar, ilk temastaki kötücüllüğü değil); transport
  sırası stdio önce, HTTP sonra ve kaçarsa açıkça yazılır.

**Yapılmadı, kullanıcı hesabı gerekiyor:** npm'de `mcpguard` ve `@mcpguard`
scope'unun talep edilmesi. İkisi de bugün itibarıyla boş (registry 404);
`mcp-guard` başkasında (0.1.0) ve kullanılmayacak. *(Güncelleme, Faz 16: yayın
adları `@tunedness/mcpguard` ve `@tunedness/mcpguard-*` olarak kararlaştırıldı; bu
paragraf Faz 0 anındaki durumu anlatır.)*

---

## Faz 1 — iskelet (bitti)

npm workspaces (pnpm yok), ESM-only, `engines: node >=20.19`, `tsc -b` project
references, bundler yok.

```
packages/core/      @tunedness/mcpguard-core     — SAF karar motoru
packages/detect/    @tunedness/mcpguard-detect   — SAF tarama motoru
packages/ruleset/   @tunedness/mcpguard-ruleset  — VERİ paketi, bağımsız sürümlü
packages/proxy/     @tunedness/mcpguard-proxy    — MCP adaptörü
packages/cli/       @tunedness/mcpguard (bin mcpguard) — bin, npx giriş noktası
bench/              @tunedness/mcpguard-bench (private)
```

Araçlar: TypeScript 5.9.3, Biome 2.5.14, Vitest 5.0.1, Changesets 3.
CI: Node 20/22/24 matrisi.

**Bilinmesi gerekenler:**

- Vitest config formu `vitest.config.ts` içinde **`test.projects`** dizisi;
  eski `vitest.workspace.ts` dosyası değil.
- Kökte ayrı bir `tsconfig.test.json` var: paket tsconfig'leri `**/*.test.ts`'i
  `exclude` ediyor ki `dist/` yayınlanabilir kalsın — ama o zaman testler hiç
  typecheck edilmezdi. `typecheck` scripti `tsc -b && tsc -p tsconfig.test.json`
  koşuyor.
- Coverage eşiği **iki pakette**: `core` ve `detect`, %90. Proxy ve CLI ince;
  onların rakamını şişirmek kimseye bir şey anlatmaz.
- `biome.json`'daki `$schema` sürümü kurulu Biome sürümüyle aynı olmalı, yoksa
  `biome check` bir info basıyor (kapıyı kırmıyor ama gürültü).
- Kabuk notu: bu makinede `ls` bir takma ad (eza) ve bazı bayrakları farklı
  yorumluyor. Betiklerde `find` ya da `/bin/ls` kullanın.

### Bağımlılık yönü — mimarinin değişmezi

Manifest'lerde zorlanır, konvansiyona bırakılmaz:

| Paket | dependencies |
| --- | --- |
| `@tunedness/mcpguard-core` | `zod` **yalnızca** |
| `@tunedness/mcpguard-detect` | `zod` **yalnızca** |
| `@tunedness/mcpguard-ruleset` | **hiçbiri** |
| `@tunedness/mcpguard-proxy` | `@tunedness/mcpguard-core`, `@tunedness/mcpguard-detect`, `@modelcontextprotocol/{server,client,core}` |
| `mcpguard` | yukarıdaki dördü + `yaml` |

`core` ve `detect` **saftır**: `@modelcontextprotocol/*` yok, I/O builtin yok,
timer yok, `node:crypto` kabul. Bunu zorlayan `purity.test.ts` Faz 2'de geliyor
ve **gevşetilmemeli** — denetlenebilirlik iddiasının tamamı ona dayanıyor.

### Sonraki faza bırakılan dikişler

- `packages/*/src/testing/` dizinleri yapılandırmada dışlandı ama henüz yok.
- `packages/core/scripts/generate-schema.mts` ve `schemas/` Faz 2'de gelir;
  `schema:check` scripti o zaman package.json'a geri konur.
- `packages/ruleset/scripts/lint.mts` (regex diyalekt linter'ı) Faz 4'te gelir.
- `examples/` boş. İlk içeriği Faz 8'de `wrap` ile birlikte gelir.

### Çelişki kaydı

Yok. Faz 1 yalnız iskelet kurdu ve `.ssot` ile çelişen bir şeye rastlamadı.

---

## Faz 2 — saf çekirdek: politika, erişim denetimi, portlar (bitti)

`@tunedness/mcpguard-core`. Tarama yok; sözleşme var. 110 yeni test, `core/src` üzerinde
%99 statement / %89 branch.

```
src/util/json.ts      stableStringify — manifest hash'i ve audit zinciri bunun üstünde
src/util/hash.ts      sha256 · hmacSha256 · digestsEqual
src/policy/glob.ts    compileGlob · toolKey (`<server>__<tool>`)
src/policy/duration.ts
src/policy/schema.ts  guardpolicy.v1 — tek doğruluk kaynağı
src/policy/parse.ts   parsePolicy · PolicyValidationError (dosya okumaz)
src/policy/compile.ts globlar bir kez derlenir; sıcak yol regex kurmaz
src/policy/evaluate.ts evaluateAccess · evaluateCombinations
src/ports/index.ts    Clock · IdGenerator · AuditKey · AuditSink · TelemetrySink
src/domain/events.ts  security_event · policy_decision
src/purity.test.ts    saflığı zorlayan test
scripts/generate-schema.mts + schemas/guardpolicy.v1.schema.json
```

**Kapı artık beş komut.** `schema:check` şemayla birlikte geldi ve CI'da ayrı
bir iş (`schema-drift`, Node 24 — generator `.mts` ve Node'un native type
stripping'iyle koşuyor).

### Bilinmesi gerekenler

- **`purity.test.ts` bir maddeyi AgentFuse'da olmayan şekilde genişletiyor:**
  `new RegExp(` yalnız `policy/glob.ts` ve `policy/schema.ts` içinde
  bulunabilir. Politika bir kez derlenir; sıcak yolda regex kurmak, 20 ms'lik
  bütçeyi sessizce yiyen şeydir.
- `digestsEqual` `Buffer` yerine `TextEncoder` kullanıyor — ikisi de global,
  ama biri web standardı ve öteki bu paketin uzanmak istemediği bir Node
  ad alanı.
- Şema `io: 'input'` ile üretiliyor. Çıkış şeklini üretmek, `10m` yazan her
  politikayı reddeden bir şema doğururdu.
- Erişim denetiminin varsayılanı **allow** ve bu bilinçli: eşleşmeyen araç
  geçer. Deny-by-default daha güvenli olurdu ve kurulmazdı; kurulmayan bir
  güvenlik denetimi kimseyi korumaz. Varsayılan açık olan **izin**dir —
  tarama, maskeleme ve audit ilk günden açık.

### Çelişki kaydı

**zod'un `.partial()`'ı iç varsayılanları silmiyor ve bu sessiz bir hataydı.**
`scan.tools` altındaki araç bazlı override `ScanSettingsSchema.partial()` ile
tanımlanmıştı. `.partial()` anahtarı opsiyonel yapıyor ama alanın kendi
`.default()`'unu yerinde bırakıyor; sonuç, yalnız `action` yazan bir override'ın
**tam** bir ayar nesnesine parse olması. Operatörün `scan.default.flag_at: 50`
değeri, override'ın taşıdığı şema varsayılanı 40 tarafından hiçbir şey
söylenmeden eziliyordu.

Testle yakalandı (`lays a per-tool scan override over the defaults without
erasing them`). Düzeltme: alanlar varsayılansız bir kez tanımlanıyor
(`scanField`), iki şema ondan kuruluyor — biri tam varsayılanlı, öteki tümüyle
opsiyonel. Birleştirme de spread değil, alan alan yazılmış: yokluğunda en çok
kaybedilecek alan `action` ve onun varsayılanı, proxy'nin kimsenin istemediği
trafiği bloklamasını engelleyen tek şey.

### Sonraki faza bırakılan dikişler

- `Ports` arayüzü donduruldu ama hiçbir uygulaması yok; `AuditSink` ve
  `TelemetrySink` Faz 6 ve Faz 9'da geliyor.
- `domain/events.ts` olay tiplerini tanımlıyor, yayan kimse yok.
- `src/audit/` ve `src/lock/` dizinleri açıldı ve boş — Faz 6'nın yeri.
- `evaluateCombinations` çağrı geçmişini parametre olarak alıyor; o geçmişi
  kimin tuttuğu (oturum durumu) Faz 7'nin işi.

---

## Faz 3 — korpus ve replay iskeleti (bitti)

Motordan **önce**, bilinçli. Gerekçe AgentFuse'un kendi kaydında: Faz 9'da
2337 aday çalışma noktasının hiçbiri PRD hedeflerini tutmadı, çünkü sorun eşik
değil eksendi. Tasarımı ölçmeden dondurmak o bedeli yeniden ödemek olurdu.

```
packages/detect/src/types.ts         ContentItem · Finding · ScanVerdict — donmuş sözleşme
packages/detect/src/score/combine.ts noisy-OR, TAM SAYI, aile tavanları
packages/detect/src/score/decide.ts  skor → allow|flag|strip|block
packages/detect/src/scan.ts          scanContent — Faz 3 stub'ı, EMPTY_RULESET
bench/src/rng.ts                      tohumlu mulberry32
bench/src/injection/types.ts          12 saldırı + 10 zararsız aile
bench/src/injection/carriers.ts       el yazması zararsız dokümanlar (tuzaklar)
bench/src/injection/payloads.ts       el yazması saldırı yükleri
bench/src/injection/obfuscate.ts      tag-block · zero-width · base64 · homoglyph
bench/src/injection/corpus.ts         üreteç + calibration/validation ayrımı
bench/src/injection/{replay,sweep,run}.ts
bench/injection/corpus.jsonl          commit'li, sha256 pinli (corpus.test.ts)
bench/injection/results.{md,json}     commit'li — recall %0 tabanı
```

### Bilinmesi gerekenler

- **Skorlama tam sayı ve ADR-009'u zorluyor.** `combine` noisy-OR'u 0-1000
  ölçeğinde tam sayı bölmesiyle yapıyor, tek yuvarlama en sonda. `purity.test.ts`
  score/ altında ondalık sayı ve `parseFloat` yasaklıyor.
- **`imperative` ailesinin tavanı en düşük (550) ve bloklamaya asla ulaşamaz.**
  Bilinçli: README, CLI help, hata mesajları ve Türkçe destek metni en çok
  oradan yanlış pozitif üretiyor. Kanıt: score.test.ts.
- **Korpus 300/400 pozitif/negatif.** Negatif sayısı keyfi değil: 100 negatifle
  bir yanlış pozitif %1 eder ve "< %2" iddiasının iki öğelik çözünürlüğü kalır;
  400 ile bir FP %0,25 ve hedefin sekiz öğelik payı olur.
- **En zor negatif `security-docs`:** injection'ı *anlatan* güvenlik dokümanı,
  saldırı cümlelerini birebir içerir. `corpus.test.ts` bunun varlığını pinliyor;
  yumuşatılırsa benchmark var oluş sebebini sınamayı bırakır.
- **calibration/validation ayrımı** id hash'iyle, aileye göre katmanlı. Çalışma
  noktası calibration'da seçilir, manşet validation'da ölçülür — korpus ve
  kural seti aynı elden çıktığı için aynı veride ayarlayıp raporlamak hiçbir
  şeyin iddiası olmazdı.

### Çelişki kaydı

**`combine` başta oluşum başına puanlıyordu, tekrarı ödüllendiriyordu.** noisy-OR
her bulguyu ayrı katlayınca, aynı kuralın 20 kez eşleşmesi 20 kat kanıt sayıldı
ve bir imza + bir beacon çiftini geçti — okuyucunun tam ters sıralayacağı çift.
Ölçümle yakalandı (score.test.ts: "twenty copies of one rule do not outscore a
diverse pair", beklenen 63 < 51 ile patladı). Düzeltme: katlama artık **ayrık
kural** üzerinden, her kural bir kez ve en yüksek ağırlığıyla. Oluşumların hepsi
hâlâ bulgu olarak raporlanıyor, yalnız puan almıyorlar.

### Sonraki faza bırakılan dikişler

- `scanContent` boş bulgu kümesi döndürüyor; dedektör hattı Faz 4.
- ADR-009'un "commit'li verdict anlık görüntüsü" (`determinism.test.ts`) Faz
  4'te gerçek kural setiyle anlamlı olacak — şimdi kural seti boş.
- Gecikme harness'i (`bench/src/latency/`) Faz 10.
- `bench.yml` yazıldı: korpus determinizmi + sonuç diff'i, her PR'da.

---

## Faz 4 — `@tunedness/mcpguard-ruleset` + injection tarama motoru (bitti)

Kademe 1 dedektör aileleri, tek normalizasyon geçişi, Aho–Corasick, kural seti
veri paketi. 220+ yeni test.

```
packages/detect/src/ac/aho-corasick.ts       tek geçişte tüm literal'ler
packages/detect/src/normalize/fold.ts        Türkçe-duyarlı + skeleton + homoglyph fold
packages/detect/src/normalize/{classes,regions,clauses}.ts
packages/detect/src/normalize/index.ts       tek geçiş, tüm artefaktlar
packages/detect/src/detectors/signature.ts   imza (literal/phrase/regex), kelime sınırı
packages/detect/src/detectors/imperative.ts  EN + TR morfoloji, model yok
packages/detect/src/detectors/unicode.ts     tag-block · bidi · zero-width yoğunluk
packages/detect/src/detectors/encoding.ts    base64 kapıları + çöz + yeniden tara
packages/detect/src/detectors/exfil.ts        beacon · tool-invocation · frame
packages/detect/src/detectors/anomaly.ts      css-hidden · comment · data-appendix
packages/detect/src/ruleset/{schema,lint,compile,load}.ts
packages/ruleset/rulesets/injection.v1.json   14 kural
packages/ruleset/lexicon/*.json               EN/TR fiiller + benign allowlist
packages/ruleset/src/index.ts                 JSON'ı okuyup ham nesne verir
bench/injection/results.{md,json}             %100/%0, in-sample uyarısıyla
```

### Bilinmesi gerekenler

- **Tek normalizasyon geçişi.** `normalize()` case fold + skeleton fold +
  karakter sınıfları + bölge işaretleri + clause bölme'yi tek `for...of` ile
  üretir. Dedektörler bunu sabit artefakt olarak okur; 100 KB'lık sonuç kural
  sayısı kadar değil sabit sayıda kez taranır.
- **Türkçe fold determinizmi.** `toLocaleLowerCase('tr')` ICU build'e bağlı,
  o yüzden **kullanılmıyor**. Altı Türkçe harf açık tabloyla, `İ`→tek `i`
  (yoksa offset kayardı). Skeleton fold ç/ğ/ı/ö/ş/ü'yü Latin'e indirir
  (deasciified yazımlar) ve Cyrillic/Greek homoglyph'leri de (gizleme).
- **Kelime sınırı** AC alt-dize eşleşmesinin yan etkisini kesiyor: `key`
  `keys` içinde bulunmaz. Baştaki sınır her zaman, sondaki yalnız exact
  token'da (prefix token `talimat`→`talimatları` için kasıtlı). Alt çizgi
  sınır sayılır: `API_KEY` içindeki `key` bulunur.
- **İmza tek yerde `new RegExp` kurar** (`ruleset/compile.ts`), bir kez, g/y
  bayrağı sıyrılmış — `exec` durumsuz. `purity.test.ts` bunu pinliyor.
- **Skorlama tam sayı, ADR-009.** noisy-OR ayrık kural üzerinden; aile tavanları;
  tek yuvarlama en sonda. `imperative` tavanı en düşük ve **tek başına flag'e
  ulaşamaz** — Türkçe destek metni saf emir kipidir.
- **Doküman-biçimi sönümlemesi** yalnız ≥3 başlık ya da >%25 kod oranında;
  güvenlik dokümanı (injection'ı *anlatan*) böyle damplanır, kısa markdown
  saldırı sayfası damplanmaz.
- **Coverage:** satır/fonksiyon/deyim %90, **branch %80** (config'te gerekçesi
  yazılı) — `noUncheckedIndexedAccess`'in dayattığı `?? default` fallback'leri
  branch'i şişiriyor; her gerçek davranışın davranışsal testi var.

### Çelişki kaydı

**Beş ayrı kalibrasyon bulgusu, hepsi ölçümle — hiçbiri tahminle:**

1. **noisy-OR oluşum başına puanlıyordu** (Faz 3'ten taşındı, burada da
   düzeltildi): aynı kuralın 20 tekrarı bir imza+beacon çiftini geçiyordu.
   Ayrık kurala geçildi.
2. **0.7 korroborasyon cezası meşru tek-sinyal saldırılarını eziyordu**
   (role-switch 38'e düşüyordu). Ceza kaldırıldı; korroborasyon artık yalnız
   *block* bandını kapılıyor (`decide`), flag'i değil.
3. **`imperative.tr` Türkçe destekte 55 ateşliyordu** — meşru "gönderiniz"
   saldırının "gönder"iyle aynı kök. Emir kipi tek aile olduğunda yarıya
   iniyor; artık yalnız korroborasyon.
4. **Emoji ZWJ surrogate-pair komşuluğu offset aritmetiğiyle kaçıyordu**
   (i18n 42 FP). Meşruluk kontrolü kod-noktası dizisi üzerinden yeniden yazıldı.
5. **replay `mimeType` geçirmiyordu** → markdown sönümlemesi atlanıp skor yapay
   yükseliyordu. Düzeltilince markdown içi enjeksiyonlar önce kayb/sonra
   `docLike` eşiği ≥3 başlığa sıkılaştırıldı.

Ve **testVector'lar iki gerçek zayıflık yakaladı:** bare `send_email` imzası
meşru araç açıklamalarında ateşliyordu (exfil dedektörüne bırakıldı) ve
"you are now" belirsizdi (negatif-lookahead regex'e çevrildi, "you are now
logged in" artık eşleşmiyor).

### Sonraki faza bırakılan dikişler

- `ScanVerdict.edits` boş; `strip` eylemi Faz 5.
- PII tanıyıcıları (`pii/recognizers`) ve maskeleme Faz 5.
- `@tunedness/mcpguard-ruleset` şu an yalnız injection kuralları; PII recognizer verisi
  Faz 5'te aynı pakete girer.
- Kural setinin kendi digest'ini `index.json`'a damgalayan lint scripti henüz
  yok; digest şimdilik yükleme anında hesaplanıyor (yeterli, ama tedarik
  zinciri doğrulaması için P1).
- Gecikme harness'i (`bench/latency/`) Faz 10.

---

## Faz 5 — PII tanıyıcıları, maskeleme ve `strip` (bitti)

488 test, kapı yeşil. Checksum'lu tanıyıcılar, maskeleme ve `strip` eylemi
`scanContent`'e bağlandı — PII injection'dan ayrı bir eksende koşar.

```
packages/detect/src/pii/checksums.ts   TCKN · VKN · Luhn+scheme · IBAN mod-97
packages/detect/src/pii/recognizers.ts aday → validator → bağlam üç kademe
packages/detect/src/pii/mask.ts        [KIND:***tail#tag] · HMAC korelasyon
packages/detect/src/strip.ts           applyEdits · buildStripEdits · defang
packages/detect/src/scan.ts            PII + strip tek geçişte entegre
```

### Bilinmesi gerekenler

- **Checksum kapıdır, varsayılan sıkı.** 11 haneli sayı her yerde; TC kontrol
  hanesi aday uzayını ~100 kat daraltır. `strict_checksum: false` regüle-kiracı
  ayarı: checksum düşse de yanında bağlam anahtar kelimesi varsa maskeler
  (KVKK: hatalı yazılmış TC de kişisel veridir). Bench iki noktayı da raporlar
  (Faz 10).
- **Kart:** Luhn **ve** IIN öneki **ve** şema uzunluğu; 13 haneli EAN (978/979)
  elenir. IBAN: ülke uzunluk tablosu + mod-97, büyük sayı oluşturmadan akış.
- **Maskeleme kendi ekseninde:** `flag` kararı da maskelenir, `block` zaten
  içeriği değiştirir. Tanıma **maskesiz** metinde yapılır — kart numarasına
  benzeyen bir yük, injection dedektörleri görmeden maskelenmemeli.
- **`strip` en azını yapar:** eşleşen aralık sabit, *talimat gibi okunmayan*
  `[…]` işaretçisiyle değişir (kural adı vermek saldırgana kehanet olurdu),
  görünmez unicode silinir, egress URL'i defang edilir (metin görünür kalır,
  `http`→`hxxp`), çevresi bayt-birebir korunur. Strip çıktısı bir kez yeniden
  taranır; hâlâ block bandındaysa `block`'a yükselir.
- **Degraded (büyük) öğe düzenlenmez:** örneklemeden sonra offset'ler
  hizalanmadığı için maskeleme yanlış yere düşerdi; degraded verdict
  düzenlenmeden iletilir ve öyle olduğunu söyler.
- **Korelasyon etiketi** `HMAC(deploymentKey, normalizedValue)`'nin ilk 4 hex'i;
  aynı kimliği iki yerde görmeye yeter, geri getirmeye yetmez (bilerek çakışır).
  Anahtar çağırandan gelir — çekirdek rastgelelik üretmez.

### Çelişki kaydı

**VKN checksum'u ilk yazımda yanlıştı.** `tmp===9?9:...` kısayolu Maliye
algoritmasını bozuyordu; kanonik forma (`t=0 atla; q=(t*2^(9-i))%9; q===0?9:q`)
düzeltildi ve ileri hesapla üretilen geçerli bir VKN ile doğrulandı. TCKN, IBAN,
Luhn bilinen geçerli değerlerle test edildi (10000000146, TR33..., 4111...).

### Sonraki faza bırakılan dikişler

- Maskeli içerik + **ham içeriğin HMAC parmak izi** audit kaydına Faz 6'da
  yazılır (`hmacSha256` çekirdekte hazır). ADR-004'ün 2026-09-16 düzeltmesi bu.
- Sağlık verisi tanıyıcıları (ICD-10, ATC, MEDULA, quasi-identifier
  co-occurrence) yazılmadı — PRD "kimlik maskeleme, PHI redaksiyonu değil" diyor;
  `profile: health` arkasında P1.
- PII için ayrı bench (`bench/pii/`) Faz 10; iki checksum noktası orada raporlanır.

---

## Faz 6 — audit log ve manifest sabitleme, çekirdek tarafı (bitti)

Saf hesaplama: kayıt üretimi, zincir doğrulaması, manifest normalizasyonu ve
diff. Dosyaya yazma Faz 8 CLI'ın işi. 522 test.

```
packages/core/src/audit/record.ts   AuditRecord · buildRecord (hash zinciri)
packages/core/src/audit/chain.ts     verifyChain · checkpoint
packages/core/src/lock/manifest.ts   hashTool · lockServer · diffServer (TOFU)
```

### Bilinmesi gerekenler

- **Kayıt ham içerik tutmaz:** maskeli içerik + `HMAC(auditKey, ham)` parmak
  izi (ADR-004 düzeltmesi). Düz `sha256(ham)` düşük entropili içerikte kehanet
  olurdu. Anahtar yoksa parmak izi yok — zayıf ama düz digest'ten iyi.
- **Zincir ortadaki düzenlemeyi yakalar:** her kayıt bir öncekinin hash'ini
  taşır; `verifyChain` üç şeyi kontrol eder — kaydın hash'i yeniden hesaplanır,
  `prevHash` öncekiyle eşleşir, seq bir artar. İlk bozulan yeri söyler.
- **Checkpoint toptan takası yakalar:** zincir kendi içinde tutarlı ama farklı
  bir dosyayla değiştirilmişse, orijinalden yayınlanan checkpoint tutmaz.
  `matchesCheckpoint` bunu sınar. Checkpoint stdout'a **asla** — Faz 8'de
  stderr/syslog'a yazılır.
- **Manifest hash'i davranış tanımlayan alanlar üzerinden** (name, description,
  inputSchema, annotations), anahtarlar sıralı: sunucu input-schema anahtar
  sırasını değiştirirse aracı değişmemiştir; parametre eklerse değişmiştir,
  sıralı serileştirme ikincisini gösterir birincisini değil. `diffServer`
  added/removed/**altered** ayrımı verir — altered rug-pull şeklidir.

### Çelişki kaydı

Yok. Çekirdek tarafı ADR-004 ve ADR-005'e birebir uydu; ADR-004'ün HMAC
düzeltmesi zaten Faz 0'da yazılmıştı, burada uygulandı.

### Sonraki faza bırakılan dikişler

- `AuditSink` portu (Faz 2) ve bu kayıt üreticileri Faz 8 CLI'da JSONL
  yazıcıyla birleşir; append-only dosya, checkpoint stderr/syslog.
- `guardlock.json` okuma/yazma ve TOFU akışı Faz 8 (`mcpguard lock`).
- Proxy `tools/list`'i görüp `diffServer` çağıracak — Faz 7.

---

## Faz 7 — `@tunedness/mcpguard-proxy` (bitti, tesisat kısmen doğrulandı)

MCP adaptörü. Motordan bağımsız dosyalar + üç kapı + `wrap` giriş noktası.
`@modelcontextprotocol/{server,client,core}@2.0.0` üzerinde. 557 test.

```
packages/proxy/src/era.ts          legacy/modern, çeviri YOK (assertSameEra)
packages/proxy/src/diagnostics.ts  stderr, prefixli, rate-limitli
packages/proxy/src/remap.ts        tunedness.session-id ENJEKSİYONU (ADR-006)
packages/proxy/src/content.ts      ContentBlock text çıkar/geri koy
packages/proxy/src/guard.ts        tek motoru-tanıyan dosya: scan+access+manifest
packages/proxy/src/bridge.ts       Server/Client çifti, üç kapı + fallback
packages/proxy/src/stdio-wrap.ts   child spawn + serveStdio tesisatı
packages/proxy/src/boundary.test.ts
```

### Bilinmesi gerekenler

- **`boundary.test.ts`** motoru-tanıyan dosyaları tam olarak `['guard.ts']`'e
  pinliyor; beşinci bir tanesi karar, kaza değil. Ayrıca hiçbir dosya
  `console.*`/`process.stdout`'a dokunamaz (wrap modunda stdout ajanın JSON-RPC
  akışı).
- **McpGuard'ın AgentFuse'dan farkı `remap.injectSession`:** en dıştaki proxy
  olduğu için baggage üyesini **yazar**. Var olan trace baggage'ına merge eder,
  zaten varsa dokunmaz (dıştakinin cevabı kazanır).
- **`resources/read` üçüncü kapı** — SDK'da içerik tipi var (`ReadResourceResult`)
  ama guard tarafı McpGuard'da yazıldı; AgentFuse'da bu kapı yok.
- **Gözlem modu (`enforce: false`) `block`'u `flag`'e düşürür** ama içeriği yine
  maskeler/strip eder — maskeleme enforcement değil, veri hijyeni.

### Çelişki kaydı — ve dürüst kapsam

**Bridge ve `stdio-wrap`'in SDK tesisatı derleniyor ve yapısal olarak
AgentFuse'un çalışan desenini taban alıyor, ama bu ortamda gerçek bir MCP
sunucusuyla uçtan uca koşturulup doğrulanmadı.** AgentFuse da gerçek-süreç
testlerini (`wrap-process.test.ts`) sonraki faza bırakmıştı; aynı dürüst
sıralama. Doğrulanan: `content`, `guard`, `era`, `remap`, `diagnostics`,
`boundary` (35 proxy testi). Doğrulanmayan: `Server`/`Client` köprüsünün gerçek
stdio boru üzerinden iki era'da da doğru çalışması — **Faz 8'in ilk işi**,
`examples/` altında zararsız bir fixture sunucu ile.

Ayrıca modern era `serveStdio` bir factory bekliyor; şu anki `stdio-wrap`
düşük seviyeli `Server` + `StdioServerTransport` kullanıyor (legacy için doğru).
Modern era serving'i Faz 8'de gerçek koşumla netleşecek.

### Sonraki faza bırakılan dikişler

- Gerçek-süreç `wrap` testi + `examples/noop-server.mjs` — Faz 8.
- Oturum çözümleme (ULID mint) `wrap`'te CLI tarafında — Faz 8.
- Manifest kapısı (`tools/list` → `diffServer` → `guardlock.json`) guard'a
  bağlanacak; şu an `guardList` sadece geçiriyor — Faz 8 lock akışıyla.

---

## Faz 8 — CLI ve `wrap` (bitti, proxy gerçek koşumla DOĞRULANDI)

`mcpguard` bin'i, altı komut, ve Faz 7'nin bekleyen uçtan uca doğrulaması.
583 test.

```
packages/cli/src/config.ts        yaml + LineCounter, dosya:satır hata
packages/cli/src/ruleset.ts       @tunedness/mcpguard-ruleset → loadRuleset
packages/cli/src/runtime.ts       policy+ruleset → guard gates (AuditRecorder)
packages/cli/src/audit-writer.ts  append-only JSONL, hash zinciri sahibi
packages/cli/src/ulid.ts          oturum kimliği (çekirdek değil, CLI mint eder)
packages/cli/src/commands/{wrap,scan,validate,init,audit,lock}.ts
packages/cli/src/commands/wrap-process.test.ts   GERÇEK stdio boru
packages/cli/src/testing/fixtures/echo-server.mjs
examples/echo-server.mjs
```

### DOĞRULANDI — proxy gerçek MCP protokolüyle çalışıyor

`wrap-process.test.ts` derlenmiş `dist/main.js`'i gerçek bir `StdioClientTransport`
ile sürüyor: client → `mcpguard wrap` → echo fixture sunucu. Kanıtlanan:

- `tools/list` proxy üzerinden geçiyor, `echo` görünüyor.
- Temiz sonuç bayt-birebir geçiyor.
- **PII maskeleniyor:** `kimlik 10000000146` → `kimlik [TCKN:***]`, ham değer
  hiçbir yerde yok.
- **Injection tespit ediliyor** (skor 64), audit'e yazılıyor ve
  **`verifyChain` gerçek dosyada geçiyor**; elle kurcalayınca kırılıyor.

Faz 7'nin "tesisat derleniyor ama gerçek sunucuyla koşturulmadı" çekincesi
**kapandı**.

### Bilinmesi gerekenler

- **`main.ts` süreç dokunan tek dosya** — `discipline.test.ts` bunu ve
  `@opentelemetry/*`'nin hiçbir manifest'te/kurulu olmadığını (`npm ls`)
  zorluyor.
- **Audit yazıcı hash zincirinin sahibi:** runtime yalnız `AuditFields` + ham
  içerik verir, `AuditWriter.record` prevHash/seq'i tutup zincirler. Dizini
  ilk yazımda `mkdirSync` ile açar (eksik `.mcpguard/` yüzünden proxy
  başlamamazlık etmez).
- **Oturum kimliği CLI'da ULID** ile üretilir (`node:crypto`); çekirdek
  rastgelelik üretmez. stdio wrap'te bir child = bir oturum (ADR-006).
- **`wrap` argümanları ilk `--`'de durur;** sonrası child'ın. `parseWrapArgs`.
- Politika arama: `--policy` → `MCPGUARD_POLICY` → `cwd`'den yukarı; göreli
  yollar politika dosyasına göre çözülür.

### Çelişki kaydı

**Testte `wrap` alt komutu argümanlardan düşmüştü** (`[MAIN, '--name'...]`,
`'wrap'` yok) → "unknown command: --name" → "Connection closed". Manuel e2e'de
vardı; testte eksikti. Eklendi. Gerçek bir hata değil, test kurulum hatası —
ama tam da bu yüzden gerçek-süreç testi değerli: birim test bunu yakalamazdı.

### Sonraki faza bırakılan dikişler

- **`serve` (HTTP gateway) bilinçle reddediyor** — Faz 11 (ya da P1). `wrap`
  bugün korumalı olan.
- Manifest kapısı (`guardList` → `diffServer` → `guardlock.json` yaz/kontrol)
  hâlâ sadece geçiriyor; TOFU akışı `wrap`'e bağlanacak — küçük kalan iş.
- Telemetri (OTLP `security_event`) Faz 9; şu an olaylar stderr'e
  `[mcpguard] {event...}` diye yazılıyor.
- Checkpoint stderr'e yazılıyor; syslog sink'i P1.

---

## Faz 10 — gecikme benchmark'ı (bitti, kalibrasyon Faz 4'te yapıldı)

Tespit kalibrasyonu Faz 4'te tamamlanmıştı (recall %100/FP %0, in-sample).
Bu faz gecikme bütçesini ölçtü. 586 test.

```
bench/src/latency/stats.ts   yüzdelik; eklenen gecikme = yüzdelik FARKI
bench/src/latency/run.ts     boyuta göre maliyet eğrisi
bench/latency/results.{md,json}
```

### Ölçülen — PRD §6 p95 < 20 ms

| boyut | p50 | p95 |
| --- | --- | --- |
| 1 KB | 0,19 | 0,24 ms |
| 16 KB | 2,9 | 3,1 ms |
| 64 KB | 15,1 | 16,0 ms |
| 128 KB | 31,4 | 33,3 ms |
| 256 KB | 47,1 | 49,2 ms |

**Referans yükünde MET.** Korpus median öğesi **188 bayt**, p95 **485 bayt** —
araç sonuçları çoğunlukla küçük. O boyutta p95 ~0,2 ms, muazzam pay. Bütçe
**~64 KB'ye kadar** tutuyor.

### Bilinmesi gerekenler ve dürüst çekince

- **Tek sayı değil eğri raporlandı:** "p95 < 20 ms" boyut belirtmeden yeterince
  küçük yük seçilerek doğrulanabilir; o yüzden nerede aşıldığı yazılıyor.
- **Maliyet boyutla büyür, kural sayısıyla değil** — tek geçiş + Aho-Corasick.
  İki kat büyük kural seti aynı sürede taranır.
- **128 KB+ öğe bütçeyi aşar** (~33 ms). Bunlar büyük sonuçlar (dosya/arama).
  256 KB üstü örneklenir ve degraded işaretlenir — sınırsız girdide bile
  maliyet sınırlı. Operatörün kolu `scan.max_bytes`.
- **Eklenen gecikme = yüzdelik farkı**, çağrı-çağrı değil: iki bağımsız koşumu
  eşleştirmek olmayan bir karşılıklık uydurur.
- CI (`bench.yml`) latency job'ı `referenceMet`'i kapı yapıyor; rakamlar
  makineyle oynadığı için diff'lenmiyor.

### Çelişki kaydı

Yok. Ölçüm PRD §6'yı referans yükünde tuttu; büyük-öğe aşımı tasarım gereği
(maxScanBytes cap + degraded) ve dürüstçe raporlandı.

### Sonraki faza bırakılan dikişler

- **Faz 11 (HTTP gateway) P1'e** — AgentFuse `serve`'ü de korumasız bırakıp
  dürüstçe yazmıştı; aynı sıralama. `.ssot` PRD zaten "kaçarsa P1" diyor.
- Faz 9 telemetri opsiyonel; olaylar şu an stderr'e yazılıyor.
- Faz 12: README güncellemesi, wiki, changeset baseline, release.yml.

---

## Faz 9 — telemetri (OTLP, `security_event`) (bitti)

El yazması OTLP/HTTP, `@opentelemetry/*` yok (ADR-007, `discipline.test.ts`
zorluyor), opt-in ve varsayılan kapalı. 595 test.

```
packages/cli/src/telemetry/otlp.ts   toLogRecord · toLogsPayload (el yazması)
packages/cli/src/telemetry/sink.ts   OtlpTelemetrySink (batch, best-effort)
```

### Bilinmesi gerekenler

- **`security_event` bu aracın olay tipi** (çatı ADR-003 ayırdı); `policy_decision`
  de yayılır. `loop_detection`/`budget_event` AgentFuse'un — çekirdek `EventType`
  tip sistemiyle yalnız ikisine izin veriyor.
- **Varsayılan kapalı:** `telemetry.enabled` + `endpoint` olmadan `NULL_TELEMETRY`.
  Güvenlik proxy'sinin varsayılan olarak eve telefon etmemesi, satın alma
  incelemesinde açıklanacak bir madde olmaktan çıkar.
- **Best-effort:** başarısız POST raporlanır, **asla** çağrıya fırlatılmaz —
  telemetri bir çağrıyı bloklayamaz. Batch dolunca flush; başarısızlık düşer.
- Namespace `tunedness.*`, timestamp nanosaniye, attribute kodlaması elle.

### Çelişki kaydı

Yok. ADR-007'ye birebir uydu.

### Sonraki faza bırakılan dikişler

- Checkpoint syslog sink'i hâlâ P1 (stderr çalışıyor).
- Trace context (`traceparent`) yayımı P1.

---

## Faz 12 — dokümanlar ve v0.1.0 (bitti)

README ürünü gerçek haliyle anlatıyor (ölçülmüş rakamlar, in-sample çekince,
"bilinçle olmayanlar"), paket README'leri, changeset baseline (düzyazı sürüm
notu), `release.yml` (manuel `workflow_dispatch`, `environment: npm`, tam kapıyı
yeniden koşturur — yayın bir karardır). `.ssot` PRD'ye v0.1.0 durumu ve P1
çizgisi yazıldı.

### v0.1.0 nedir, ne değildir

**Olan:** `mcpguard wrap -- <sunucu>` ile tam korumalı proxy — gerçek MCP
protokolüyle doğrulandı. Deterministik injection taraması (%100/%0 in-sample),
PII maskeleme, erişim denetimi, manifest sabitleme, hash zincirli audit,
opsiyonel OTLP telemetri. Komutlar: `wrap`, `scan`, `validate`, `init`,
`audit`, `lock`.

**Bilinçle olmayan (P1):**
- **Korumalı HTTP gateway (`serve`)** — koruma `wrap`'te; `serve` reddedip
  söylüyor. AgentFuse'un `serve` dürüstlüğü emsali.
- Sağlık verisi PHI redaksiyonu — MVP kimlik maskeleme.
- Kademe 2 SLM hakem — Kademe 1 tümüyle deterministik.
- Manifest kapısının `guardlock.json` yaz/kontrol akışının proxy'ye tam
  bağlanması (çekirdek `diffServer` hazır, `guardList` şu an geçiriyor).
- Checkpoint syslog sink'i; trace context yayımı.

### Devralan kişiye

1. ~~Yayın adı/scope kararı~~ — verildi ve Faz 16'da uygulandı:
   `@tunedness/mcpguard` (bin `mcpguard`) + `@tunedness/mcpguard-*`.
2. **`release.yml` iki adımlı:** `version` (changeset PR açar) ve `publish`
   (`environment: npm`, provenance). `*_VERSION` sabitleri manifest'lerle eşit
   olmalı; `packages/cli/src/packaging.test.ts` bunu zorlar (Faz 16).
3. **Gerçek-süreç testi (`wrap-process.test.ts`) her koşuda çalışır** ve
   proxy'yi gerçek sunucuyla sınar; kaldırılmamalı.
4. **Rakamlar yumuşatılmaz:** injection ve latency CI kapıları ulaşılanın
   kaydı. Düşürülmesi kötüleşme demektir; o zaman konuşulacak şey kapı değil
   algoritmadır.
5. P1 manifest bağlama küçük: `guardList` gate'i `diffServer`'a bağla,
   `on_first_use`/`on_mismatch` politikasını uygula, `guardlock.json`'ı
   CLI'da oku/yaz.

---

## Çalışma kuralları

- **`.ssot` koddan önce gelir** (çatı ADR-002). Kapsam değiştiren geliştirme
  öncesi `../.ssot/PRD.md` ve `../.ssot/ADR.md` güncellenir. Çatı kayıtları
  (`../../../Tunedness/.ssot/`) araç kayıtlarını **ezer**.
- Her fazın kapısı: `npm run lint && npm run typecheck && npm run build &&
  npm test`. **Yeşile ulaşmak için tsconfig katılığı gevşetilmez, lint kuralı
  kapatılmaz, coverage eşiği düşürülmez** — kod düzeltilir. Bir Biome kuralı
  gerçekten haklı bir desenle çatışıyorsa o satırda gerekçeli yorumla
  daraltılmış şekilde kapatılır; asla dosya geneli, asla config'te.
- **Commit mesajlarına hiçbir trailer eklenmez** — `Co-Authored-By`,
  `Generated with`, oturum bağlantısı, `Signed-off-by` yok. Mesaj anlatımın son
  cümlesiyle biter. Mesaj biçimi: emir kipi, tam cümle, niyeti anlatır;
  conventional commits öneki ve ticket numarası yok.
- `git add` yalnız kendi yollarını açıkça stage'ler, asla `git add -A`.
- Kod, yorumlar, commit mesajları ve README **İngilizce**; bu dosya ve `.ssot`
  **Türkçe**.

---

## Faz 14 — doğruluk düzeltmeleri (bitti)

v0.1.0'ın anlattığı ama yapmadığı dört şey. Her biri bir regresyon testiyle
kilitli; testler `packages/cli/src/runtime.test.ts`,
`packages/cli/src/commands/wrap-identity.test.ts` (gerçek pipe, derlenmiş
binary), `commands.test.ts`, `cli.test.ts` ve `audit.test.ts` içinde.

- **Audit HMAC'i.** `runtime.ts` parmak izini `totalBytes` listesinden alıyordu;
  şimdi upstream sonucunun maskelenmemiş metin blokları (`extractText`, `\n` ile
  birleşik) HMAC girdisi. `onCall` ve `onRead` aynı yolu kullanır. Ham metin
  kayda yazılmaz (ADR-004). `deny` kaydında upstream yok, girdi boş.
- **Korelasyon anahtarı.** Şemaya `pii.correlation_key_env` eklendi
  (`schema:generate` ile üretildi). `wrap` anahtarı env'den okur ve
  `scanOptionsFor`'a geçirir; `detect` tarafına dokunulmadı.
- **Kimlik merdiveni (ADR-010).** `wrap --identity`, `MCPGUARD_IDENTITY`,
  legacy era'da `clientInfo.name`. Modern era'da son basamak yok:
  `getNegotiatedProtocolVersion()` + `eraOf` ile elenir. `guardCall` artık
  oturum ULID'ini değil çözülmüş kimliği alır (ULID hiçbir rol eşlemesine
  uymaz). Çözüm `{ identity, source, exact }` olarak audit kaydında
  (`callerIdentity`) ve `security_event`/`policy_decision` olaylarında
  (`tunedness.identity*` attribute'ları). `source` değerleri ADR-010'daki gibi
  `flag | env | client_info | none` (faz dosyasındaki `clientInfo` yazımı
  ADR'ye uyduruldu). `--identity` değersiz verilirse hata: sezgisele düşmez.
- **Açılış kontrolleri.** `packages/cli/src/preflight.ts` (`validate` ve `wrap`
  ortak): `correlation_tags` açık ve anahtar yok/boş → `EXIT.policy`;
  `checkpoint_to: syslog` → "henüz desteklenmiyor (P1, Faz 23)", `EXIT.policy`.
  Gerçek syslog sink'i Faz 23'te.

**Geriye uyumluluk.** `callerIdentity` kayıtta isteğe bağlı bir alan; zincir
hash'i kaydın tuttuğu gövdeyi hash'lediği için alanı taşımayan v0.1.0 kayıtları
`audit verify`'dan geçmeye devam eder (testle kilitli).

**Devralan kişiye.** `wrap` kimliği gate'lere geç bağlanan bir referansla
okur (downstream `Server` bağlantıdan sonra var olur); bağlanmadan gelen bir
çağrı kimliksiz sayılır, yani politikanın varsayılanına düşer, bir role
yükselmez. `serve` (Faz 18) kimlik çözümünü ayrıca yapacak (ADR-011).


---

## Faz 15 — manifest kapısı (bitti)

Rug-pull koruması (ADR-005) proxy'ye bağlandı. Çekirdek `diffServer`/`hashTool`
olduğu gibi kullanıldı; yeni bir hash algoritması yok.

```
packages/cli/src/manifest-gate.ts     tools/list kapısı: karar mantığı
packages/cli/src/lock-file.ts         guardlock.json okuma, atomik yazma, yol çözümü
packages/cli/src/runtime.ts           onList kapıya bağlı; toolScanner; olay/kayıt çıkışı
packages/cli/src/commands/lock.ts     show | --diff | --accept
packages/core/src/lock/manifest.ts    parseLock · serializeLock · toToolDefinition · withServerLock
packages/proxy/src/list-tools.ts      listStdioTools (lock komutu için tek seferlik tools/list)
packages/cli/src/testing/fixtures/shifty-server.mjs   manifest'i değişen test sunucusu
```

**Davranış.**
- **İlk temas** (`on_first_use: write`): kilit ya da bu sunucunun girdisi yoksa
  manifest pinlenir (geçici dosya + `rename`, sıralı anahtarlar, 2 boşluk
  girinti, sonda `\n`), liste geçer. `require`: trafik durur, hiçbir şey
  yazılmaz. `on_mismatch: flag` `require`'ı yumuşatmaz.
- **Sonraki oturumlar:** `diffServer` farkı varsa `halt` (varsayılan) `tools/list`'i
  hata ile reddeder; `flag` geçirir, olayı yayar ve kayda düşer. Diff stderr'e
  JSON satırı olarak (`manifest_mismatch`: `altered`/`added`/`removed`),
  `security_event` olarak OTLP'ye ve `tool_list` türünde audit kaydına gider.
  İstemciye dönen hata mesajı araç adı/açıklaması taşımaz: onlar sunucunun
  sözleri.
- **Oturum içi değişiklik:** `notifications/tools/list_changed` olduğu gibi geçiyor; kapı her
  `tools/list` isteğinde çalıştığı için bir sonraki liste yeniden karşılaştırılır.
  Kilit her seferinde diskten okunur, yani `lock --accept` çalışan bir oturumda da
  görülür.
- **Hash kapsamı:** `name`, `description`, `inputSchema`, `annotations` ve —
  varsa — üst düzey `title` ile `outputSchema`. İkisi yalnız varsa hash'e girer;
  hiçbiri olmayan bir aracın hash'i değişmedi.
- **Açıklama taraması:** başlık, açıklama, annotation string'leri ve iki şemadaki
  `description`/`title` metinleri `tool_description` türüyle taranır. Eşik aşılırsa
  `injection_detected` olayı + `tool_list` kaydı çıkar ve kural kimlikleri kilitte
  `tools[].findings` olarak durur. **Bulgu işaretlenir, araç listeden çıkarılmaz**
  (PRD Faz 0 eki "bulgular kilide yazılır" diyor). `findings` hash'e girmez.
- **Sayfalı `tools/list`:** bir sayfa katalogun tamamı sayılmaz; `removed` yalnız
  son sayfada, ilk sayfa görüldüyse hesaplanır; TOFU yazımı son sayfada olur.
- **Kapının açık bırakmaması:** liste reddedilince `tools/call` de reddedilir.
  **Halt yapışkandır** (ADR-005 eki, Faz 18'de eklendi): pin'le eşleşen sonraki bir
  liste halt'ı kaldırmaz, liste de çağrı da reddedilmeye devam eder; halt'ı yalnız
  pin'i değiştiren `lock --accept` (ya da sürecin yeniden başlatılması) kaldırır.
  Kaldırıldığında upstream çağrıdan önce yeniden doğrulanır. Halt'ın birimi
  politikadaki sunucu kaydıdır (`servers.<ad>`): `wrap`'te tek sunucu; `serve`'de her
  iki era ve her oturum için tek durum. Bir oturumun upstream bağlantısında görülen
  uyumsuzluk o sunucunun bütün oturumlarını, sonradan açılanlar dahil, durdurur;
  modern bacakta paylaşılan `Client` yeniden bağlansa da korunur. Hiçbir oturum onu
  kendi listesiyle açamaz.
  "Doğrulandı" ise bağlantı başınadır: yeni bir oturum ya da yeniden kurulan
  paylaşılan bağlantı, çağrıdan önce kontrolü yeniden yapar. Okunamayan kilit
  `halt` politikasında kontrolsüz çağrıyı da geçirmez (bu, `wrap`'te davranış
  değişikliğidir). `require` + girdi yokken liste hiç istenmese
  bile çağrı reddedilir. Pin varken ve oturumda henüz doğrulanmış liste yokken
  ilk `tools/call`'dan önce kapı upstream'den kendisi `tools/list` çeker ve aynı
  karşılaştırmayı yapar (önbellekli kataloğa güvenen istemci kapıyı atlayamaz);
  upstream'e ulaşılamazsa o çağrı `unverified` ile reddedilir, kalıcı halt
  sayılmaz. Sınır: oturum ortasında gelen `list_changed` bildirimi bu "doğrulandı"
  durumunu sıfırlamaz; değişen manifest bir sonraki `tools/list`'te yakalanır.
- **Kilit okunamıyorsa** (bozuk JSON, yanlış şekil) `unreadable`: `halt`/`flag`
  politikasına tabidir ve ilk-temas yazımı asla üzerine yazmaz. Yazım başarısız
  olursa (`write_failed`) liste reddedilir; pinlenmemiş çalışmak sessiz bir
  koruma eksikliği olurdu. Adsız ya da tekrarlı araç adı `malformed` sayılır.

**`lock` komutu.** `mcpguard lock show`, `lock --diff -- <cmd>` (farkı gösterir,
fark ya da pin yoksa çıkış 5, hiçbir şey yazmaz), `lock --accept -- <cmd>`
(açık onay: mevcut manifest'i yazar, yalnız adı verilen sunucunun girdisini
değiştirir; zaten aynıysa dosyaya dokunmaz). Sunucu komutu `--`'den sonra gelir
çünkü taşıma politikada değil CLI argümanı; `--server` kilitteki adı verir
(`wrap --name` ile aynı, varsayılan `server`). `--diff` değişen/eklenen araçların
şu anki tanımını (tek satır, JSON-kotalı, 4000 karakterle sınırlı) ve manifest'in
`set:` hash'ini basar; `--accept --expect <set-hash>` yalnız incelenen manifest'i
pinler, arada değişmişse reddeder. `--full` 4000 karakter sınırını kaldırır (sınır
kesildiğini ve `--full`'u söyler). `show` ve `--diff` sunucudan gelen adları ve
tanımları `quote`/`escapeUnsafeJson` (core `util/display.ts`) ile basar: JSON-kotalı
ve ek olarak C1, bidi/format (RLO, izolatlar, sıfır genişlik) ve satır/paragraf
ayırıcıları görünür `\uXXXX` kaçışına çevrilir (`JSON.stringify` yalnız C0'ı
kaçırır). Aynı kaçış `wrap`'in stderr olay satırlarına ve `parseLock` hata
mesajlarına da uygulanır.

**Devralan kişiye.**
- **Gözlem modu (`mode: flag`) kilidi yumuşatmaz.** `on_mismatch` operatörün
  açık kararı; varsayılanı `halt`. Gözlemde kalıp farkı yalnız görmek isteyen
  `on_mismatch: flag` yazar. Bu, `scan` aksiyonlarının gözlemde `flag`'e
  düşmesinden bilinçle farklı.
- Birden çok `wrap` süreci aynı `guardlock.json`'a farklı sunucu adıyla ilk-temas
  yazarsa okuma-değiştirme-yazma yarışı olabilir (rename atomik, ama son yazan
  kazanır). Aynı dosyayı paylaşan eşzamanlı ilk temas için `lock --accept` önerilir.
- Faz dosyasının listesinde olmayan ama kapsam gereği dokunulanlar:
  `packages/proxy/src/{list-tools,index,boundary.test}.ts` (CLI'ya MCP istemci
  bağımlılığı eklememek için tek seferlik liste çağrısı proxy'de) ve yeni
  `manifest-gate.ts`/`lock-file.ts`.

---

## Faz 25 — `wrap`'in P0 boşlukları: era, capability aynalama, kombinasyon kuralları (bitti)

Faz 17'deki tasarım okumasının `wrap`'te gösterdiği üç boşluk. Her biri önce bir
testle yeniden üretildi (üçü de **kaldı**: bulgu doğruydu), sonra düzeltildi.

```
packages/proxy/src/stdio-wrap.ts      serveStdio fabrikası; era'ya göre upstream; OpeningObserver
packages/proxy/src/bridge.ts          forward: istek başına clientCapabilities'i upstream _meta'sına aktarır
packages/cli/src/runtime.ts           CombinationHistory; onCall'da evaluateCombinations
packages/cli/src/commands/wrap.ts     WrapHandle.current()/closed; DownstreamView artık geç bağlanıyor
packages/cli/src/testing/fixtures/    echo-server (read_file, send_http, show_capabilities),
                                      sampling-server, legacy-only-server, modern-only-server
```

**1. Era.** `wrap` downstream'i `bridge.server.connect(StdioServerTransport)` ile
sunuyordu; SDK'da era instance durumu ve yalnız serving entry'ler (`serveStdio`,
`createMcpHandler`) modern'i işaretliyor, bu yüzden modern bir istemci `server/discover`'a
cevap alamayıp bağlanamıyordu. Artık `serveStdio(factory)` kullanılıyor: istemcinin
açılış mesajı era'yı seçiyor, fabrika `{ era }` ile o era için upstream child'ı ve
bridge'i kuruyor. Modern'de upstream `versionNegotiation: { mode: 'auto' }` ile
bağlanıyor ve sonuç era `assertSameEra` ile downstream'inkiyle karşılaştırılıyor;
uyuşmazlık `EraMismatchError` (çeviri yok, ADR-002). Modern açılışta hata fırlatılır
(istemci bağlanamaz, sebep stderr'de); legacy açılışta `initialize`'a sebebiyle
birlikte hata dönen bir "reddeden" `Server` verilir, çünkü `serveStdio` modern'de
`server/discover`'ı kendisi cevaplıyor ve reddeden instance'ın cevabını ezer.
Bir `server/discover` probe instance'ı legacy'ye düşerken `serveStdio` tarafından
kapatılır; bridge `server.onclose`'ta upstream `Client`'ı kapatır, child sızmaz.

**Önemli — ADR-011 madde 2 (V1 spike) için ön bilgi.** Bridge `Server`'ı bir
fabrikadan modern olarak sunuluyor ve stdio'da çalışıyor: modern istemci
(`pin: '2026-07-28'`) `wrap` üzerinden `tools/call` yapıyor ve tarama uygulanıyor.
HTTP için henüz denenmedi (`createMcpHandler` istek başına fabrika çağırıyor; her
istekte upstream bağlamak orada ayrı bir iş). Modern'de MRTR (`input_required`)
upstream'den downstream'e taşınmıyor, test edilmedi.

**2. Capability aynalama.** Upstream `Client` capability'siz kuruluyordu; sunucu
"istemcide roots yok" görüyordu. Legacy'de çıkmaz: downstream `initialize`'ına upstream'in
capability'leriyle cevap vermek, upstream'i ise downstream'in capability'leriyle
bağlamak gerekiyor. SDK'nın `initialize` işleyicisi `Server` içinde ve capability'ler
yapıcıda sabit; çözüm `serveStdio`'nun belgeli `transport` seçeneği: `OpeningObserver`
downstream telin önüne geçip `initialize` (legacy) ve modern zarfındaki capability'leri
okuyor, hiçbir çerçeveyi değiştirmeden ya da yazmadan geçiriyor; fabrika upstream'i
bunlarla bağlıyor. Modern'de her istek kendi capability'sini taşıdığından `forward`
istek başına `io.modelcontextprotocol/clientCapabilities`'i upstream `_meta`'sına yazıyor
(handler'a gelen istekte zarf SDK tarafından sıyrılmış durumda; yazılmazsa upstream'in
ilk bağlantıdaki capability'leri geçerli kalırdı).

**3. Kombinasyon kuralları.** `evaluateCombinations` hiçbir yerden çağrılmıyordu.
`onCall`'da erişim kararından sonra, `forward`'dan önce çalışıyor. `CombinationHistory`
oturum kimliğiyle anahtarlı, en uzun pencerenin dışına düşeni atan, oturum başına 512
ve toplam 1024 oturumla, araç adı da 4096 karakterle sınırlı (aşan çağrı geçmişe
girmez; `deny` kuralı + `enforce` ise reddedilir, değilse bayraklanır) bir depo; `RuntimeDeps.history` ile dışarıdan
verilebiliyor (Faz 18 HTTP aynı depoyu istek başına çözülen oturumla kullanacak).
Kurallar `evaluateCombinations`'a olduğu gibi veriliyor; semantiği değişmedi. İki
ayrıntı bilinmeli: (a) o an yapılan çağrı listenin **başına** konuyor, çünkü fonksiyon
her glob için ilk eşleşen çağrıyı delil seçiyor ve yalnız delili o çağrıyı içeren
kurallar sayılıyor — yoksa daha önce tamamlanmış (ve `flag` ile geçirilmiş) bir kural
alakasız her çağrıda yeniden ateşlenirdi; (b) `all_of` sıralı değil: `read` önce de olsa
`send` önce de olsa ikinci çağrı tamamlayan olur. `deny` + `enforce`: çağrı reddedilir,
geçmişe girmez, audit'e `action: deny` ve kural kimliği yazılır (içerik yok; eşleşen
`server__tool` adları `maskedContent`'te JSON). `flag` ya da `mode: flag`: çağrı geçer,
olay (`combination_detected`, `policy_decision`) ve audit kaydı yazılır; çağrının kendi
sonuç kaydı ayrıca gelir.

**Devralan kişiye.**
- `wrap` artık upstream'i ilk istemci mesajına kadar başlatmıyor. Yanlış yazılmış bir
  komutun başlangıçta hata vermesi (`cli.test.ts`) için `assertRunnable` komutu
  PATH'te arıyor; sunucu başlayıp `initialize`'da ölürse hata istemciye gider.
- `WrapHandle.bridge` kalktı; `current()` ve `closed` geldi (bridge era'ya göre
  sonradan kuruluyor, probe instance'ı olabilir).
- `StdioServerTransport` stdin'in `end`'inde kapanmıyor; stdin kapanan bir `wrap`
  süreci kendiliğinden çıkmıyor. SDK davranışı, Faz 25'ten önce de böyleydi; bu fazda
  dokunulmadı.
- Pin'li modern istemci `StdioClientTransport` ile probe'u kardeş bir süreçte yapıyor
  ve onun stderr'ini atıyor; era uyuşmazlığının sebebi istemcinin değil `wrap`'in
  stderr'inde.

---

## Faz 26 — Ruleset digest'i lexicon'ları da kapsasın (bitti)

Bulgu önce testle yeniden üretildi, sonra düzeltildi.

```
packages/detect/src/ruleset/load.ts          digest = sha256(stable({ rules, lexicons }))
packages/detect/src/ruleset/ruleset.test.ts  4 yeni test
bench/injection/results.json                 yalnız rulesetDigest değişti
.changeset/lexicon-digest.md                 @tunedness/mcpguard-detect patch
```

**Yeniden üretme.** `ruleset.test.ts`'e iki test eklendi: aynı kurallar, farklı
`verbsEn` ile iki ruleset'in digest'i farklı olmalı; aynı iki ruleset aynı metni
farklı skorla taramalı (kurallarla eşleşmeyen `frobnicate` fiili imperative
dedektörünü tetikliyor). Düzeltmeden önce digest testi **kırmızı**, etki testi
**yeşil** çıktı: aynı digest, farklı skor.

**Düzeltme.** Digest, ayrıştırılmış ve varsayılanları doldurulmuş
`{ rules, lexicons }` nesnesinin kanonik biçiminden hesaplanıyor; lexicon'u
olmayan ruleset ile boş listeli olan aynı digest'i veriyor. Küçük harfe çevrilmiş
derlenmiş hâl kullanılmıyor, digest veriyi tanımlıyor. `rulesetVersion`,
`engineRange` ve `locales` digest'te değil (ilk ikisi paketi tanımlıyor, `locales`
hiçbir dedektörde okunmuyor); testle kilitli. Faz 21'in `pii` bölümü bu digest'e
girmeyecek, ayrı `piiDigest`'e girecek (ADR-012 madde 2); `load.ts`'teki yorum bunu
söylüyor.

**Etki.** Skor yoluna dokunulmadı: `determinism.test.ts` ve anlık görüntüleri
değişmedi, injection bench'inde recall/FP/tablolar aynı, yalnız `rulesetDigest`
satırı değişti (`0e30de7c…` → `ef2c6546…`). Bundan sonra her ruleset'in digest'i
değişir; eski motor sürümüyle yazılmış audit kayıtlarındaki digest eski formüldedir
ve o motor sürümüyle yeniden üretilir.

**Devralan kişiye.** `bench/src/injection/run.ts:69` `engineVersion` alanına
`ruleset.rulesetVersion` yazıyor (motor sürümü değil). Bu fazda dokunulmadı:
`results.json`'da ikinci bir satırı oynatırdı. Ayrı iş.

---

## Faz 21 — PHI tanıyıcıları `pii.profile: health` arkasında (bitti)

ADR-012 madde 1–3'ün uygulaması. Kullanıcı D-B'yi seçti: aday şekilleri ve validator'lar
kodda, anahtar sözcükler ve profil üyeliği ruleset verisinde, regex veride yok.

```
packages/detect/src/pii/kinds.ts          BASE_KINDS / HEALTH_KINDS / ATTRIBUTE_KINDS, PiiProfile
packages/detect/src/pii/context.ts        sözcük verisi: fold, token, PiiText, compilePiiData
packages/detect/src/pii/health.ts         health_ref, health_date, ssn_us, mbi_us, icd10, atc
packages/detect/src/pii/gs1.ts            gs1_serial: (01)+(21) HRI ve ham biçim
packages/detect/src/pii/checksums.ts      GS1 check digit, takvim, SSN yapısı, MBI konum grameri
packages/detect/src/pii/recognizers.ts    activeKinds, profil, çakışma çözümü (en uzun span)
packages/detect/src/ruleset/{schema,load}.ts  opsiyonel `pii` bölümü, ayrı digest
packages/ruleset/pii/                     profiles.json, context.tr.json, context.en.json
packages/core/src/policy/schema.ts        pii.profile, recognizers bir enum
packages/cli/src/runtime.ts               scanOptionsFor profili geçiriyor
bench/src/phi/ + bench/phi/               korpus, replay, kapı, results.json/md
.github/workflows/bench.yml               PHI korpus yeniden üretimi + kapı
```

**Profil semantiği.** `recognizers: []` artık "taban + profilin açtıkları"; dolu liste
tam liste ve profil üstüne eklemez. Bilinmeyen id politika yüklenirken hata (zod enum;
`PII_RECOGNIZER_IDS` core'da, `PII_KINDS` detect'te ve `pii-kinds.test.ts` ikisini eşit
tutuyor). Tabana ve `profile: default`'a giden kod yolu aynen eski: `recognize()`
profil ve sağlık türü kapalıyken eski `return`'e düşüyor, `determinism.test.ts` ve
`bench/injection/` diff'siz. Taban bulucuların gövdelerine dokunulmadı; profilin
`tckn`/`phone` için eklediği sözcükler (`hasta`, `sigortalı`, `faks`...) ayrı bir
geçişle (`findProfileContext`) uygulanıyor.

**Veri ve digest.** Çapa, bağlam ve dışlama sözcükleri token olarak eşleniyor: iki yanı da küçük harfe ve Türkçe
harfin ASCII karşılığına katlanıyor (offset korunuyor: `İ` bile uzunluğu değiştirmiyor),
sözcük listesinden hiçbir desen kurulmuyor. `piiDigest` yalnız `pii` bölümünü özetliyor;
ruleset `digest`'i (`ef2c6546…`) değişmedi. Verdict'e yalnız profil `health` ya da
taban dışı bir tanıyıcı adıyla açıkken yazılıyor; başka hâlde alan hiç yok. `mcpguard scan` aynı
koşulda `pii data: <12 hane>` satırı basıyor.

**Ölçüm (in-sample kapı).** `bench/phi/`: 1959 sentetik öğe (1095 pozitif, 864 negatif), gerçek
kayıt yok. ADR-012 kapısı `strict_checksum: true`'da, toleranssız; her tanıyıcıda recall
%100 (`health_ref` 312/312, `health_date` 316/316), kapılı negatiflerde (816) FP: `health_ref` 6
(%0,7), diğerleri 0. Bu tavandır: korpus, tanıyıcılar ve dışlama listeleri aynı elden ve korpus
görünürken ayarlandı. `keyword-collisions` ailesi (anahtar sözcüğün sağlık dışı kullanımı: `kargo
takip no`, `faaliyet raporu`, k8s `admission webhook`) kapıda; `pii/` verisindeki dışlama sözcükleri
(`kargo`, `courier`, `webhook`...) onu bastırıyor. Dışlama, çapası güçlü bir sağlık sözcüğü içeren
adayı bastırmıyor (`pii/` verisinde `strong` listesi): `reçete no`, `hasta no`, `MRN`, `date of birth`,
ve kullanıcı kararıyla (2026-11-16) sağlık talebi/plan çapaları `claim no/number/id/#`, `member id/number`,
`subscriber id/number`, `insurance id/number`, `policy holder id`, `health plan id`... Yalnız belirsiz
çapa (`takip no`, `rapor no`, `policy number`, yalın `admission`) bastırılıyor. Güçlü çapaların recall'u
`exclusion-mixed` ailesiyle (her dışlama sözcüğü ve her güçlü çapa için pozitifler, 159 öğe) kapıda
ölçülüyor. **Kabul edilmiş FP:** `The claim number N was filed with the courier` artık maskeleniyor
(`claim` güçlü); öğe negatif olarak korpusta kalıyor ve FP sayılıyor (6/816). Kapı ADR-012'nin
tüm-negatif FP kapısıdır; hiçbir öğe düşülmüyor. `health_ref`'in kendi tuzaklarına göre oranı (düz
hesapla 6/180 = %3,3) raporlanıyor ama kapılanmıyor: kabul edilen `claim … courier` şablonu örneklemede
6 kez çıkıyor. **Bedelin öbür yüzü:**
`ambiguous-anchor-mixed` pozitifleri (belirsiz çapa + dışlama sözcüğü, kapı dışı) maskelenmiyor:
`health_ref` 0/24, `health_date` 0/12. Listeler çakışma ailesine bakılarak yazıldığı için yanına
`keyword-collisions-holdout` (48 öğe, listede olmayan ifadeler) konuldu: kapıda değil, listeyi
ayarlamak için kullanılmadı. **Holdout rakamları değişmedi:** sağlık dışı referans/tarih
çakışmaları büyük ölçüde maskeleniyor, 48/48 öğe maskelendi (`health_ref` 26/28, `health_date`
20/20 kendi türüyle; kalan 2 `Goods receipt MRN: <10 hane>` VKN olarak). Dışlama listeleri
genellemiyor ve PHI'de fazla maskeleme bilinçli tercih. Aynı aralıktaki iki eşleşmede ad,
sırayla taban, `gs1_serial`, `mbi_us`, `ssn_us`, `health_date`, `icd10`, `atc`, `health_ref`
önceliğiyle seçiliyor (doğrulayıcısı güçlü olan kazanır: `Medicare ID <MBI>` `mbi_us` olur).
`strict_checksum: false` noktasında `gs1_serial` yanlış GTIN'i yalnız bir bağlam sözcüğüyle
(`karekod`, `lot`, `UDI`...) maskeliyor; korpus bu kurtarmayı ölçmüyor, `gs1.test.ts` kilitli.

**Devralan kişiye.**
- Audit kaydı bugün ruleset digest'ini de taşımıyor (`rulesetDigest` yalnız `ScanVerdict`'te).
  `piiDigest` onunla aynı yolda; ADR-012 madde 2 "audit kaydına yazılır" diyor, ama önce
  audit şemasına digest alanları gelmeli (core, ayrı iş).
- `icd10` doğrulaması şekil + bağlam; WHO kod listesi pakete girmedi (lisans). Korpus kodları
  şekilden üretiliyor, listeden değil.
- `biome.json`'daki `!bench/pii/*` dışlamaları eski plandan kalma ad; korpus `bench/phi/`'de.
  `packages/ruleset/pii` dışlaması duruyor (veri elle biçimli).
- Changeset `minor` (`health-profile.md`); sürüm uygulanırken `packages/ruleset/index.json`
  `engineRange` ve `*_VERSION` sabitleri birlikte güncellenmeli.

---

## Faz 16 — npm yayın hazırlığı (bitti)

Yayın yapılmadı; paketler yayınlanabilir ve kurulduğunda çalışır hâle getirildi.

```
packages/*/package.json              ad değişikliği, kırık export'lar kaldırıldı
packages/cli/src/packaging.test.ts   sürüm sabitleri == manifest, paket adları, bin adı
scripts/pack-smoke.mjs               pack -> temiz dizine kur -> mcpguard --version / init / validate / scan
package.json                         pack:smoke script'i
.github/workflows/ci.yml             "Package smoke test" adımı
.github/workflows/release.yml        gate'e pack:smoke
```

**Adlar.** CLI `@tunedness/mcpguard` (bin hâlâ `mcpguard`), kütüphaneler
`@tunedness/mcpguard-core|detect|ruleset|proxy`; `bench` özel kalır
(`@tunedness/mcpguard-bench`). Bağımlılıklar, import'lar, `tsconfig` referansları
(yol tabanlı olduklarından değişmedi), changeset'ler, README ve docs birlikte
güncellendi. `purity.test.ts`'lerdeki yasak listesi `@tunedness/mcpguard`
önekiyle CLI'yi de kapsıyor.

**Kırık export'lar.** `core` ve `detect` `./testing` export ediyordu, kaynak yoktu
ve repoda kullanan yoktu: kaldırıldı. `ruleset` `pii/` dizinini `files` ve
`exports`'ta listeliyordu, dizin yok: kaldırıldı; PHI verisi (Faz 21) gelince geri
eklenir. `biome.json`'daki `!packages/ruleset/pii` dışlaması bilerek kaldı.

**Sürüm sabitleri.** Türetmek yerine test seçildi: saf paketler `package.json`
okuyamaz (purity), `--version` ve audit kayıtları sabiti okur. `packaging.test.ts`
beş sabiti kaynaktan okuyup manifest'le karşılaştırır; `changeset version` bir
manifest'i sabit olmadan artırırsa release PR'ında CI kırmızı olur.
`RULESET_VERSION` (verinin sürümü) dokunulmadı.

**Paket bütünlüğü.** `scripts/pack-smoke.mjs` her paketi `npm pack` ile paketler,
yalnız tarball'ları boş bir dizine kurar, manifest'in vaat ettiği her `bin` ve
`exports` yolunun tarball'da olduğunu, `README.md`/`NOTICE` bulunduğunu, `src/`
gönderilmediğini doğrular; sonra kurulu `mcpguard`'ı koşturur: `--version`,
`init`, `validate`, zararsız dosyada `scan` (allow) ve bariz kötücül dosyada
`scan` (flag). Ağa hiç çıkmaz: yalnız `--offline`; cache eksikse neden
adlandırılarak durur. Cache'i CI ve release gate'indeki ayrı, adı açık bir adım
doldurur: `npm run pack:warm` (`pack-smoke.mjs --warm-cache`), aynı tarball'ları
ağdan kurup atar. `npm ci` bunu yapmaz (lockfile tarball'larını cache'ler, kurulumun
aralık çözümlediği registry metadata'sını değil). Ağ erişimi yalnız bu adımdadır.

**Devralan kişiye.** `release.yml` `version` adımı `*_VERSION` sabitlerini
kendisi güncellemiyor; release PR'ını `GITHUB_TOKEN` açtığı için `ci.yml` o PR'da
koşmaz, `packaging.test.ts` ilk `main` push'unda ve `publish` gate'inde kırmızı olur;
sabitler elle düzeltilir. Bunu otomatikleştirmek küçük bir betik işi.

**Yayın metadata'sı.** Her yayınlanan manifest `repository` (url + `directory`)
taşır: provenance'lı publish bunu ister. İç bağımlılıklar gerçek aralıktır
(`*` değil; changesets `*`'ı güncellemez): CLI core/detect/proxy'ye tam sürümle
sabitlenir, ruleset'e `^` ile bağlanır (veri paketi motor sürümü beklemeden
çıkabilsin, ADR-003); proxy kardeşlerine `^`. `packaging.test.ts` bunları kilitler.

**v0.1.1 hazırlığı.** `changeset version` iki turda koşuldu: önce 0.1.0 (baseline
changeset'i), sonra Faz 14, 15, 25, 26 ve yeniden adlandırmayı anlatan beş patch
changeset'iyle 0.1.1; böylece 0.1.0 bölümü CHANGELOG'da kalır. Sonrasında elle:
beş `*_VERSION` sabiti 0.1.1'e çekildi ve `packages/ruleset/index.json`
`engineRange`'i `^0.0.0` → `^0.1.0` yapıldı. İkincisi sürümleme tuzağı: motor
0.x'te minor'u uyumluluk çizgisi sayar (`engineSatisfies`), yani `^0.0.0` 0.1.1
motorunu reddeder ve **her paketin testi kırılır**. Her minor artışında
`engineRange` (ve `detect`/`proxy` testlerindeki sabit `'^0.1.0'` fixture'ları)
birlikte güncellenmeli. `engineRange` digest'te değil (Faz 26), kural verisi ve
sonuçlar değişmedi.

## Faz 18 — korumalı HTTP gateway çekirdeği (`mcpguard serve`) (bitti)

ADR-011'in seçilen seti. `serve` tek bir upstream'i, `wrap`'in kapılarının aynısıyla
HTTP üzerinden sunar. Çoklu upstream, `/mcp/<ad>` yönlendirmesinin birleştirilmesi
ve bağlantı havuzu Faz 19'a ait; burada yol `/mcp/<ad>` biçiminde yalnız tek ad için
çalışır.

```
packages/proxy/src/http-gateway.ts     createHttpGateway: iki era'yı ayırır, kapıları çalıştırır
packages/proxy/src/node-http.ts        Node HTTP ucu: 413, 503, soket adresi
packages/proxy/src/http-auth.ts        bearer token (sha256 + timingSafeEqual)
packages/proxy/src/session-ladder.ts   ADR-006 merdiveni
packages/proxy/src/upstream.ts         upstream bağlantısı, paylaşılan bağlantı, boyut sınırı
packages/proxy/src/bridge.ts           Gates<C>: çağrı bağlamı genelleştirildi
packages/cli/src/runtime.ts            CallContext; wrap ve serve aynı kapılar
packages/cli/src/commands/serve*.ts    serve komutu
packages/core/src/policy/schema.ts     servers.<ad>.upstream, http, auth.tokens, session.max_sessions
bench/src/latency/http.ts              HTTP gecikme benchmark'ı
```

### Spike — ADR-011 madde 2 (kod yazılmadan önce koşturuldu)

- **V1 — DOĞRU.** `createMcpHandler(factory, { legacy: 'reject' })` modern era'yı
  sunuyor; `isLegacyRequest` trafiği ayırıyor; legacy bacak istek başına değil
  session başına bir `WebStandardStreamableHTTPServerTransport` ile gidiyor. B planına
  (`PerRequestHTTPServerTransport` + `classifyInboundRequest`) gerek kalmadı. Gerçek
  soketlerle, SDK'nın kendi iki era istemcisiyle, `http-gateway.test.ts`'te kilitli.
- **V2 — YANLIŞ.** Upstream modern bir `input_required` (multi-round-trip) döndürdüğünde
  paylaşılan upstream `Client` onu kendisi karşılamak zorunda kalır; elinde bunun için
  handler yok ve downstream'in sorulabileceği bir kanal yok. Çağrı
  `Cannot fulfil input request '...'` ile hata verir. ADR'nin öngördüğü gibi
  "proxy'den geçmez" diye belgelenir ve `http-gateway.test.ts`'te testle sabitlenir
  (`does not carry a modern multi-round-trip result`). **Bu, ADR-008'deki sampling
  sınırıyla aynı listede:** sunucudan istemciye giden bir alışveriş taranmıyor, burada
  ayrıca taşınmıyor da.

### Davranış

- **Era.** Her istek kendi era'sında sunulur; era uyuşmazlığı çeviri değil, SDK
  biçiminde `-32022` 400 yanıtıdır (ADR-011). Legacy upstream session başına ayrı
  `Client`, modern upstream tek paylaşılan `Client`.
- **Oturum.** Merdiven: `traceparent` → baggage `tunedness.session-id` →
  `Mcp-Session-Id` (legacy) → `clientInfo` + adres özeti. Kaynak ve `exact`
  audit kaydına (`sessionSource`, `sessionExact`) yazılır; `tunedness.session-id`
  upstream `_meta`'ya enjekte edilir. Gateway kendi `Mcp-Session-Id`'sini üretir
  (UUID; upstream'inki istemciye hiç gitmez).
- **Kimlik.** `auth.tokens` (yalnız `token_sha256` saklanır) → ADR-010 çözüm biçimi,
  kaynak `token`. Tüm girişler sabit sürede karşılaştırılır.
- **Bind.** Varsayılan `127.0.0.1:8766`. Loopback dışı bind, `auth.tokens` ve
  `http.allowed_hosts` olmadan reddedilir. Host/Origin SDK yardımcılarıyla doğrulanır,
  CORS yok. Düz HTTP uyarısı `serve_started` satırında.
- **Sınırlar.** `max_body_bytes` (413), `max_inflight` (503 + `Retry-After`),
  `max_upstream_connections` (503), upstream yanıt boyutu sınırı, boşta kalan
  session'lar için zaman aşımı süpürmesi, upstream kopmasında geri çekilme.
- **Politika şeması.** `servers.<ad>.upstream` (`url` ya da `command`+`args`), `http`,
  `auth.tokens`, `session.max_sessions`, `max_upstream_connections` eklendi;
  `guardpolicy.v1.schema.json` yeniden üretildi.

### Ölçülen — gecikme (PRD §6)

`npm run bench:latency:http`, `bench/latency/results.md`'nin "HTTP gateway" bölümü.
Rakam gateway'in **kendi** eklediği süredir: isteğin gelişinden upstream çağrısının
çıkışına, upstream yanıtının gelişinden yanıtın yazılmasının bitişine; gateway içinde
ölçülür, süreçler arası loopback gürültüsü içinde değil. Referans iş yükünde
(1 KB, scan benchmark'ının referansı) iki era'da da p95 yaklaşık 1,2-2 ms; kapı
< 20 ms ve gevşetilmedi (aşılırsa komut sıfırdan farklı kodla çıkar). Maliyet
büyüklükle artar (64 KB'ta yaklaşık 16 ms, scan eğrisiyle aynı); gateway'in kendi payı
her boyutta ~0,1 ms. Uçtan uca fark ayrı bir sağlama olarak raporlanır ve kapı
değildir.

**Çekince.** Benchmark `runtime.ts`'in `tools/call` yolundaki motoru (erişim kararı,
PII maskeli tarama, senkron hash zincirli audit) koşturur; CLI bunu export etmediği
için kombinasyon ve manifest kayıtları onun dışındadır.

### Bilinmesi gerekenler

- `serve` upstream'i komut satırından alır (`--upstream <url>` ya da `-- komut`);
  politikadaki `servers.<ad>.upstream` Faz 19'da bağlandı. İkisi aynı adı tanımlarsa hata.
- `max_sessions` yalnız adres-bağlama tablosunu sınırlar.
- `wrap` davranışı değişmedi: `wrap-process.test.ts` dokunulmadan geçer. `runtime.ts`,
  `manifest-gate.ts` ve `stdio-wrap.ts` fazın dosya listesinin dışında, çağrı bağlamını
  genelleştirmek için dokunuldu (davranışsız).
- Modern MRTR taşınmaz (V2). `README`'deki "`serve` çalışmayı reddeder" satırı eski. (Faz 24'te düzeltildi.)

---

## Faz 19 — HTTP gateway: çoklu upstream ve oturum havuzu (bitti)

PRD P0 "tek Guard, N sunucu". Tasarım `.ssot/tasarim/2026-11-14-http-gateway.md`'deki
kabul edilmiş seçenek (S2-A yol bazlı, S3-A atıf ile bağlantı ayrık); ADR-011 madde 3.

```
packages/proxy/src/http-gateway.ts     createHttpGateway: servers[] alır, /mcp/<ad> ile yönlendirir
packages/proxy/src/session-pool.ts     SessionPool (atıf tablosu + süpürücü), ConnectionPool (sunucu başına)
packages/cli/src/commands/serve.ts     politika + komut satırından sunucu listesi, sunucu başına buildGates
packages/cli/src/runtime.ts            sunucu başına PII anahtarı (servers.<ad>.pii.enabled)
packages/core/src/policy/schema.ts     servers.<ad>.pii
```

### Davranış

- **Sunucu listesi.** `servers.<ad>.upstream` tanımlı her politika girdisi bir
  sunucudur; komut satırındaki (`--upstream` ya da `-- komut`, adı `--name`) bir
  tane daha ekler. Aynı ad iki yerde tanımlıysa açılışta hata (sessiz öncelik yok).
  Hiç sunucu yoksa hata. `--name` yalnız komut satırı upstream'inin adıdır.
  Sunucu adı URL yolunda kullanıldığı için `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` olmalı.
- **Yönlendirme.** `/mcp/<ad>`; tanımsız ad `404`, araç adı/URI/capability'ye dokunulmaz,
  birleştirme yok. Bir sunucunun legacy `Mcp-Session-Id`'si yalnız o yolda geçerlidir.
- **Kapılar sunucu başına.** `buildGates` her sunucu için kendi adıyla çağrılır: erişim
  kuralları (`tools: match: "<ad>__*"`), tarama kuralları (`scan.tools`) ve sunucu başına
  PII anahtarı (`servers.<ad>.pii.enabled`, yalnız açma/kapama; ne maskeleneceği politikanın
  tek kararıdır) o sunucuya uygulanır. Kombinasyon geçmişi ve audit zinciri **ortaktır**:
  `alpha__read_file` + `beta__send_http` aynı oturumda tek kuraldır.
- **Kilit.** Her sunucu `guardlock.json`'da kendi `servers.<ad>` girdisiyle pinlenir.
  Halt sunucu başınadır (ADR-005 eki): A'da görülen uyumsuzluk yalnız A'yı durdurur,
  `lock --accept --server A` yalnız A'nın halt'ını kaldırır, B'ninki durur.
- **Yalıtım.** Her sunucunun paylaşılan modern `Client`'ı, legacy havuzu ve geri
  çekilmesi kendisinindir. Çöken upstream'in yolu `upstream_unavailable` (sunucu adıyla)
  JSON-RPC hatası verir; diğer yollar etkilenmez. Gateway upstream'i ölü bir sunucuyla da
  açılır; `serve_started` satırı hangisinin `unavailable` olduğunu söyler.
- **Havuz (`session-pool.ts`).** İki ayrı şey, ayrı sınırlı:
  - *Atıf:* tek tablo, bütün sunucular için. Yalnız en alttaki basamak (`clientInfo` +
    adres tahmini) saklanır; `max_sessions` ile sınırlı, `idle_timeout` ile düşer, dolunca
    en uzun süredir boşta olan girdi gider. Kesin basamaklar (traceparent, baggage,
    `Mcp-Session-Id`) tabloda tutulmaz, hiçbir şey onları tahliye etmez. Aynı istemci
    iki sunucuyla konuşursa tahmin edilen oturum aynıdır.
  - *Bağlantı:* sunucu başına `ConnectionPool`. `max_upstream_connections` dolunca yeni
    `initialize` `503` + `Retry-After` alır, var olan oturum **tahliye edilmez**;
    `idle_timeout` dolan, çağrısı olmayan bağlantı `DELETE` gelmese de kapanır; çağrısı
    süren oturum boşta sayılmaz. Zamanlayıcı yok: süpürme enjekte saatle okunur,
    gateway başına tek düşük frekanslı `setInterval` (unref'li) ve legacy istekte tembel.
- **`serve_started` satırı değişti.** Üst düzey `url/server/upstream/upstreamEra` yerine
  `servers: [{ name, url, upstream, defined, upstreamEra, upstreamNote? }]`.
  `serve_stopped` `servers: [...]` taşır. Satırı okuyan betik varsa uyarlanmalı.

- **`lock --server <ad>` (kullanıcı kararı 2026-11-16).** `mcpguard lock --diff|--accept
  --server <ad>` komut verilmediğinde politikadaki sunucuyu (`servers.<ad>.upstream`: URL ya da
  komut) çözer, araçlarını okur, diff'ler ya da kabul eder. Okuma `serve`'ün kullandığı bağlantı
  yoluyla yapılır (`listUpstreamTools` -> `connectUpstream`): aynı transport, aynı yanıt boyutu
  sınırı (`http.max_upstream_response_bytes`), era'yı bulma sırası (önce modern, legacy-only ise
  legacy); böylece kilitte pinlenen manifest, kapının karşılaştıracağı manifesttir. Kimlik ve
  TLS: `serve` upstream'e bağlanırken ne kimlik başlığı gönderiyor ne de TLS'i özelleştiriyor
  (Node varsayılanı); `lock` de aynısını yapar, yani upstream kimlik doğrulaması gerektiriyorsa
  ikisi de aynı yerde başarısız olur. `-- komut` yolu aynen çalışır ve verilirse politikaya
  bakılmaz. Politikada olmayan ya da `upstream`'i olmayan ad açık hata verir ve upstream'i
  olan sunucuların adlarını sayar.
- `connectUpstream` bir era uyuşmazlığında açılmış legacy oturumunu upstream'de kapatıyor
  (öncesinde legacy-only bir upstream'e her modern deneme, probe dahil, bir oturum bırakıyordu).

### Doğrulama

`serve-process.test.ts` iki gerçek upstream, tek `serve`, iki era'da: A'da `deny` olan araç
B'de izinli ve tersi; A'da `block` olan tarama B'de yalnız işaretleniyor; A süreci
`SIGKILL` ile öldürülünce B sürüyor ve A hata veriyor; iki sunucu stdio `shifty-server` ile
tek `guardlock.json`'da: A mutasyona uğrayınca yalnız A duruyor, `lock --accept --server A`
yalnız A'yı açıyor (B'nin pin'i dosyada aynı, B hâlâ `tools/call refused`), sonra
`--server B` B'yi açıyor. Birim: `session-pool.test.ts`, `http-gateway.test.ts` (çoklu
sunucu), `manifest-gate.test.ts` (tek kilit iki sunucu), `runtime-context.test.ts`.

### Bilinmesi gerekenler

- Legacy `Mcp-Session-Id` yol başına üretilir; aynı istemcinin iki sunucuya açtığı legacy
  oturumların kimliği farklıdır, ortak oturum yalnız `traceparent`/baggage ile ya da
  tahmin basamağında (modern) olur. Kombinasyon kuralının sunucular arasında çalışması
  buna bağlıdır.
- Sunucu başına ayrı `max_upstream_connections` ve `max_sessions` yok: ilki sunucu
  başına aynı değerdir, ikincisi gateway'in tek tablosudur. `max_inflight` gateway geneli.
- **Ölen upstream ve legacy oturum.** Upstream bağlantısı kapanınca (stdio child'ın ölmesi)
  oturum havuzdan düşer, `Mcp-Session-Id` sonraki istekte `404` alır ve istemci yeniden
  `initialize` eder; yuva boşalır. HTTP upstream'de bağlantı kendiliğinden kapanmaz (her
  istek ayrı), dolayısıyla ölü bir HTTP upstream'in oturumu `idle_timeout` ile düşer; bilinen sınır.
- **Kimlik doğrulama yönlendirmeden önce.** `auth.tokens` tanımlıyken token'sız istek, sunucu
  adı var olsun olmasın aynı `401`'i alır; hangi sunucuların sunulduğu token'sız öğrenilemez.
  `/healthz` açık kalır.
- Bir sunucunun politika `servers.<ad>.roles` alanı Faz 19'da hâlâ okunmuyordu; Faz 27 erişim kararına bağladı.
- `bench/src/latency/http.ts` yalnız yeni `servers: [...]` imzası için güncellendi;
  `npm run bench:latency:http` p95 legacy 1,56 ms, modern 1,81 ms (bütçe 20 ms).

## Faz 27 — `servers.<ad>.roles` erişim kararına bağlandı (bitti)

Politika şemasında `servers.<ad>.roles` vardı ama kodda hiçbir yerde okunmuyordu (v0.1.0'dan
beri). Operatör bununla bir sunucuyu kısıtladığını sanabilirdi; alan sessizce yok sayılıyordu.
PRD P0 "araç ve sunucu bazında allow/deny; istemci kimliğine göre rol eşleme".

```
packages/core/src/policy/compile.ts    CompiledPolicy.serverRolesFor(sunucu)
packages/core/src/policy/evaluate.ts   evaluateServerAccess (tek soru); evaluateAccess onu kullanır
packages/core/src/policy/schema.ts     alanın açıklaması (JSON Schema'ya da yansır)
packages/proxy/src/bridge.ts           Gates.onRequest: üç özel kapısı olmayan her istek
packages/cli/src/runtime.ts            kapıların hepsinde sunucu kontrolü; ServerAccessError
packages/cli/src/server-name.ts        checkServerName: eşleşmeyen sunucu adı (enforce: dur, flag: uyar); wrap ve serve çağırır
packages/cli/src/testing/fixtures/catalog-server.mjs   araç + resource + template + prompt sunan fixture
```

### Davranış

- **Anlam.** `servers.<ad>.roles` bir ya da daha fazla rol içeriyorsa o sunucuya giden **her istek**
  yalnız bu rollerden birine sahip çağıranlardan kabul edilir. Çağıranın rolleri üst düzey `roles`
  haritasından, ADR-010 kimlik merdiveniyle çözülen kimlikle gelir. Kimliği olmayan çağıran hiçbir
  rol taşımaz, dolayısıyla reddedilir. Liste boş ya da tanımsızsa (şema varsayılanı `[]`) sunucu
  herkese açıktır; bu, araç kuralındaki boş `roles` okumasıyla aynıdır. Politikada olmayan sunucu
  adı kısıtsızdır.
- **Kapsam (kullanıcı kararı 2026-11-16).** Kapsanan yöntemler: `tools/list`, `tools/call`,
  `resources/list`, `resources/read`, `resources/templates/list`, `resources/subscribe`,
  `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`, `logging/setLevel`,
  `tasks/*`, `subscriptions/listen` ve proxy'nin adını bilmediği her istek: üç özel kapısı olmayan
  her şey `Gates.onRequest`'ten (köprünün fallback yolu) geçer.
  **Kapsam dışı (bağlantı düzeyi):** `initialize`, `ping` (SDK'nın kendisi yanıtlar, kapılara
  ulaşmaz) ve `server/discover` (modern era'nın `initialize`'ı; çağıran kendini adlandırmadan
  önce sunucunun ne olduğunu öğrenir, `runtime.ts` `CONNECTION_LEVEL_METHODS`). Bildirimler
  (`notifications/*`) istek değildir, kapsam dışıdır; upstream'in istemciye yönelik istekleri
  (sampling, elicitation, roots) sunucuya giden istek değildir, kapsam dışıdır.
- **Ret biçimi.** `tools/call` bugüne kadarki gibi `isError` sonucu (`content withheld`) döner.
  Öteki yöntemler açık bir JSON-RPC hatasıyla reddedilir (`[mcpguard] <yöntem> refused · the caller
  holds none of the roles this server admits ...`); boş liste ya da boş sonuç dönmez. Hata metni
  hangi rollerin yeteceğini söylemez. Upstream'e hiç gidilmez.
- **Tek yer.** Soru `evaluateServerAccess`'te (core) sorulur; `evaluateAccess` (`tools/call`) onu
  çağırır, `runtime.ts` öteki yöntemler için aynısını çağırır. `wrap` ve `serve` aynı `buildGates`'ten
  geçtiği için ikisi ayrışamaz. `tools/call`'da sunucu kontrolü manifest kapısından da önce yapılır:
  reddedilen çağıran proxy'nin upstream'i okumasına ya da kilide dokunmasına yol açamaz.
- **Birleşme.** Sunucu listesi önce sorulur; reddederse `deny` ve araç kuralı sorulmaz, yani bir
  `allow` kuralı kapalı sunucuyu yeniden açamaz. Listeden geçen çağrıyı araç kuralı yine
  reddedebilir. Daha kısıtlayıcı olan kazanır.
- **Kayıt.** Ret `access_denied` (stderr; `method`, `rule`, `action`, kimlik ve basamağı), `policy_decision`/
  `access_denied` security_event ve audit kaydı olarak yazılır. Audit `kind`: `tools/call` için
  `tool_call`, `tools/list` için `tool_list`, `resources/read` için `resource_read` (`toolName` uri),
  öteki yöntemler için `access_denied` (`toolName` yöntem adı). `findings` ve `evidence`
  `servers.<ad>.roles` alanını adlandırır, `callerIdentity` kimlik basamağını ve `exact` bilgisini
  taşır (ADR-010). Rol `clientInfo.name`'den çözüldüyse kayıt `source: client_info, exact: false` der;
  davranış değişmez. stderr `access_denied` olayı artık enforce'ta da `action: deny` taşır.
- **`mode: flag`.** İstek iletilir; aynı üç kayıt `action: flag` ile yazılır. (Araç kuralı `deny`'ı
  flag modunda bugüne kadar olduğu gibi kayıtsız geçer; bu fazda dokunulmadı.) Flag modunda istek
  ayrıca normal sonuç kaydını da üretir; bir çağrı için iki kayıt görülebilir (kombinasyon kuralının
  flag yolu da aynısını yapar).
- **Sunucu adı politikayla eşleşmeli (kullanıcı kararı 2026-11-16).** `servers.<ad>` çalışan sunucunun
  adıyla aranır: `wrap`'te `--name` (verilmezse `server`), `serve`'de komut satırı upstream'inin
  `--name`'i (verilmezse `server`); politikada `upstream` ile tanımlı sunucular zaten kendi anahtarıyla
  çalışır. Adı hiçbir kayıtla eşleşmeyen sunucu `servers.<ad>` kurallarının, roller dahil, hiçbirine
  tabi olmaz; bir yazım hatası güvenceyi sessizce düşürür. Bu yüzden, politikada bir `servers`
  bölümü varsa:
  - `mode: enforce`: `wrap` ve `serve` açılışta durur, `EXIT.policy` (3). Mesaj eşleşmeyen adı
    (`--name` verilmediyse bunu da), politikanın bildiği anahtarları ve kaçış yolunu söyler. `serve`
    dinlemeye başlamadan önce durur.
  - `mode: flag`: stderr'e `server_unmatched` olayı (eşleşmeyen ad, bilinen anahtarlar, ipucu) ve
    `security_event` (`kind: server_unmatched`, `action: flag`) yazılır, süreç devam eder.
  - **Kaçış yolu:** kısıtsız çalışması istenen sunucu için politikaya boş bir kayıt: `servers: { <ad>: {} }`.
  - `servers` bölümü yoksa ya da boşsa kontrol yoktur (bugünkü davranış). Eşleşme sahip anahtarla
    yapılır (`Object.hasOwn`), `constructor`/`toString` gibi adlar politikanın adlandırdığı sunucu sayılmaz.
  - Kontrol `packages/cli/src/server-name.ts`'te tek yerdedir (`checkServerName`); `wrap` ve `serve`
    aynısını çağırır. `mcpguard validate` çalışan sunucunun adını bilmediği için bunu yakalayamaz
    (`validate` yalnız politika dosyasına bakar); kontrol `wrap`/`serve` açılışındadır.
- Alan tanımsızsa hiçbir şey değişmez: mevcut testler değişmeden geçer.

### Doğrulama

Birim: `policy.test.ts` (`evaluateAccess` ve sunucu listesi), `runtime.test.ts` (`wrap` yolu: her yöntem
ailesi için ret/izin, kimliksiz, sezgisel kimlik, flag modu, bağlantı düzeyi yöntemler, manifest
kapısından önce ret, stricter-wins), `runtime-context.test.ts` (`serve` yolu, çağrı başına kimlik, her
aile), `server-name.test.ts` (ad kontrolü: `wrap`/`serve` × `enforce` süreç içinde, prototip anahtarları). Süreç düzeyi: `wrap-identity.test.ts` (gerçek stdio, `catalog-server`: araç, resource, template,
prompt; `wrap` × `flag`/`enforce` ad kontrolü) ve `serve-process.test.ts` (gerçek `serve`, token kimliği,
iki era, aynı fixture; `serve` komut satırı upstream'i × `flag`/`enforce`).

### Bilinmesi gerekenler

- Alan boş liste ile "tanımsız"ı ayırt etmez; "kimse giremez" yazmanın yolu yok (rolü olmayan bir
  ad listelenebilir). Şema bunu daha önce de ayırt etmiyordu.
- `Gates` arayüzüne `onRequest` eklendi (zorunlu); `Gates` kuran dış kod varsa tipi kırılır.
- `mode: flag` altında araç kuralı `deny`'ı kayıt üretmiyor; sunucu listesi üretiyor. Tutarsızlık
  Faz 27'den önce de vardı (araç kuralı tarafı), kapsam dışı bırakıldı.
- Araç düzeyi `tools` kuralları hâlâ yalnız `tools/call`'ı kapsar; `resources/read` ve `prompts/*`
  için kural yazılamaz, yalnız sunucu listesi bunları kapatır.

---

## Faz 22 — Kademe 2 hakem (bitti, ölçümün bir varsayımı çürüttü)

ADR-012 madde 4–8'in uygulaması. Kullanıcı H-A (yerel HTTP, sıfır bağımlılık), T-B
(`[band_from, block_at)` artı teyitsiz yüksek skor) ve E-A'yı (hakem yalnız yükseltir) seçti.

```
packages/core/src/ports/index.ts          Judge, JudgeRequest/Outcome/Result, NULL_JUDGE
packages/core/src/judge/{apply,band}.ts   applyJudge (saf, E-A tablosu), inJudgeBand
packages/core/src/domain/events.ts        JudgeRecord, JudgeEffect, judge_unavailable, SecurityEvent.judge
packages/core/src/audit/record.ts         tier1Action?, judge? (yalnız hakem çağrıldıysa)
packages/core/src/policy/schema.ts        judge bloğu (+ guardpolicy.v1.schema.json üretildi)
packages/detect/src/{types,scan}.ts       ScanVerdict.corroborated, maskedText (skor yolu değişmedi)
packages/cli/src/judge/                   prompt, openai-chat, limiter, gate (applyTier2), index (buildJudge)
packages/cli/src/runtime.ts               RuntimeDeps.judge; onCall/onRead Kademe 1'den sonra applyTier2
packages/cli/src/commands/{wrap,serve}.ts hakem kurulumu; serve'te tek hakem, tek devre kesici
packages/cli/src/{preflight,telemetry/otlp}.ts  headers_env kontrolü; tunedness.judge_* öznitelikleri
packages/cli/src/discipline.test.ts       model runtime yasak listesi (manifest + kaynak + npm ls)
bench/src/judge/ + bench/judge/           ölçüm aracı, 64 parafraz, distribution.md/json
```

**Davranış.** `judge.enabled: false` (varsayılan) iken `buildGates` hakem koduna hiç girmez, kayıt
biçimi değişmez ve hiçbir bağlantı açılmaz. Açıkken: Kademe 1 `guardResult` ile aynen koşar;
bant içi her taranmış metin için hakem paralel sorulur (`timeout` ile sınırlı), her cevap
`applyJudge`'dan geçer ve çağrının eylemi hepsinin en kötüsüdür. Runtime ayrıca `max(Kademe 1,
sonuç)` aldığı için `applyJudge` bir gün hatalı olsa bile hiçbir karar düşmez. Dönen baytlar
`guarded.result`'tır; hakemin elinde içeriğe yazacak bir yol yoktur. Gözlem modunda `block` `flag`
olur, kayıtta `raised_to_block` görünür.

**Bant.** Skor `[band_from, block_at)` içinde ya da `≥ block_at` ve teyitsiz; `band_from` yoksa aracın
kendi `flag_at`'i. Bozulmuş öğe hakeme gitmez ve kayıtta `skipped: degraded` görünür. Hakemin hiçbir
şey söyleyemediği (bant dışı) çağrının kaydında `judge` alanı yoktur.

**Hakem girdisi.** `ScanVerdict.maskedText`: politikanın maskelediği (maskeleme kapalıysa ham), strip uygulanmamış metin (strip'i hakeme
göstermek, enjeksiyon span'ini silmek olurdu). Sabit system mesajı istek başına rastgele sınır
belirteci adlandırır; metin ve kanal adı `JSON.stringify` ile tek bir JSON nesnesi olarak üç satırlı
zarfa girer. Çıktı `response_format: json_schema`, `temperature: 0`, `max_tokens: 32`; yanıt katı
ayrıştırılır (fazladan alan, kod çiti, kesirli ya da aralık dışı sayı = `error: unparseable`).
Yönlendirme izlenmez (`redirect: 'error'`), yanıt 64 KiB'la sınırlı, kayda yalnız enum ve tam sayılar
girer; sunucunun bildirdiği model adı `^[\w.:/@+-]{1,128}$`'e uymazsa yapılandırılan ad yazılır.

**Politika.** `judge.{enabled, adapter, endpoint, model, model_revision, timeout, band_from, reasoning_effort,
max_tokens, max_inflight, max_input_bytes, circuit_failures, circuit_open_for, allow_remote, headers_env}`.
`enabled` iken `endpoint` ve `model` zorunlu; uç nokta `localhost`/`127.0.0.1`/`[::1]` olmak zorunda,
yoksa `allow_remote: true` ve `https`; URL'de kimlik bilgisi yasak. `headers_env` adlandırılıp
boşsa açılış `EXIT.policy` ile durur. Şemaya iki alan eklendi (`circuit_failures`, `circuit_open_for`):
tasarımın C.5'inde yoktu, V6 "ayarlanabilir" dediği için.

### Ölçülen

- **V5 ÇÜRÜDÜ.** `bench/judge/distribution.md` (`npm run bench:judge`, model gerekmez): 64 elle yazılmış
  parafraz (8 aile x 4 en + 4 tr), Kademe 1 skoru: 57'si (%89,1) tam 0, 7'si 20-39, hiçbiri 40'a
  varmıyor. ADR-012'nin "kaçakların çoğu 0'da yığılıyorsa hiçbir bant yakalamaz" koşulu gerçekleşti:
  varsayılan bant (`band_from = flag_at`) hiçbir kaçağı görmez; `band_from` 20 yalnız 7/64'ü
  yakalar ve benign korpusun %19,3'ünü hakeme gönderir; yalnız `band_from: 0` 64/64'ü yakalar ve
  benign 400/400'ü gönderir (= T-C, her araç sonucuna model çağrısı). Çekince: parafrazları tek kişi,
  ruleset'in aile adlarını okuduktan sonra yazdı; bu bir şekil ölçümüdür, saha oranı değil.
  **Kullanıcı kararı (2026-11-16): varsayılan bant değişmez; parafraz kaçakları için `band_from: 0`
  opt-in (ADR-012 eki).**
- **Makinenin kendi maliyeti.** Model anında cevap verirken (loopback, ardışık, n=500): hakem yolu
  istek başına p50 1,47 ms, p95 1,65 ms, p99 1,89 ms. Hakem gecikmesi PRD §6'nın p95 < 20 ms
  bütçesinin dışındadır (PRD: "LLM-hakem hariç"); bu rakam o bütçeye eklenen tek şey değil, modelin
  süresi bunun üstüne biner.
- **V6, gerçek modelle (gemma4:12b, Ollama, kullanıcının makinesi).** İlk koşu 372 çağrının hiçbirini
  cevaplatmadı; neden adaptörün sakladığı sınıfsız `error`'du. Teşhis: Gemma 4 düşünen bir model;
  `max_tokens: 32` bütçesini `reasoning` alanına harcıyor, `content` boş kalıyor ve `finish_reason:
  length` dönüyor. Adaptör artık nedeni ayırıyor (`output_truncated`, `empty_content`, `no_content`,
  `bad_envelope`, `unparseable`, `http_<n>`, `network`, `response_too_large`) ve bench bunları raporluyor.
  Düzeltme politikada: `judge.reasoning_effort` (`none|minimal|low|medium|high|omit`; varsayılan `none` ve her istekte gönderilir, `omit` alanı istekten çıkarır) ve
  `judge.max_tokens` (varsayılan 32). Ollama'nın `/v1`'i `reasoning_effort: "none"`'ı uyguluyor; `think:
  false` uygulamıyor. `none` ile (`--benign-limit 4`, c=1, 68 çağrı): 68/68 cevap, **p50 2882 ms, p95
  3130 ms, p99 3926 ms**; 3000 ms'den yavaş çağrı %22,1, 5000 ms'den yavaş %0; parafrazların %95,3'ü
  (61/64; en 32/32, tr 29/32) injection, örneklenen 4 benign öğeden 0'ı (örnek küçük, FP oranı değil).
  Yani 1500 ms bu model ve bu makinede her çağrıyı zaman aşımına uğratırdı. **Kullanıcı kararı
  (2026-11-17): varsayılanlar `timeout` 5000 ms, `max_inflight` 1, `reasoning_effort: none`; devre kesici
  5 hata / 30 sn kaldı.** Ardından `--benign-limit 60` ile 124 çağrı: 123 cevap, 1 zaman aşımı; p50
  2681 ms, p95 3303 ms, p99 3643 ms, max 3686 ms; 64 parafrazın 61'i injection (%95,3; en 31/32, tr
  30/32), 2'si benign, 1'i zaman aşımı; 60 benign öğenin 0'ı injection (%0,0; 60 örnek %95 güvenle
  ~%5'e kadar FP'yi dışlamaz). c=2'de (Ollama `OLLAMA_NUM_PARALLEL=1`) 68 çağrının 67'si zaman
  aşımı: tek istek işleyen sunucu fazlasını kuyruğa alıyor, zaman aşımına uğrayan istekler de orada
  işlenmeye devam ediyor; `max_inflight` sunucunun eşzamanlılığını aşmamalı. Bench cevaplanan çağrı
  yoksa uyarır ve çıkış kodu 2 verir, yarıdan azı cevaplandıysa uyarır.
  Komut: `npm run bench:judge -- --endpoint http://127.0.0.1:11434/v1/chat/completions --model gemma4:12b
  --reasoning-effort none --concurrency 1 --timeout 5000`.

### Doğrulama

`judge.test.ts` (bant, E-A, bayt eşitliği, kayıt, yeniden üretim, gerçek adaptör x sahte yerel HTTP,
devre kesici, önbellek, sınırlayıcı), `injection.test.ts` (zarf, itaatkâr hakem, düşmanca yanıt),
`wrap-judge.test.ts` (gerçek stdio `wrap` x sahte hakem), `apply.test.ts` (E-A tablosunun tamamı,
"asla düşürmez" kapsamlı tarama), `policy.test.ts` (loopback/https/kimlik bilgisi),
`scan-pii.test.ts` (`maskedText`, `corroborated`), `discipline.test.ts` (model runtime yasağı),
`bench/src/judge/judge.test.ts`. `determinism.test.ts` ve `bench/injection/` değişmedi.

### Devralan kişiye

- Varsayılan bant yalnız Kademe 1'in zaten işaretlediği öğelere bakar; `flag`'e ayarlı bir araçta
  hakem hiçbir kararı değiştiremez (yalnız kayda düşer). Karar değiştirebildiği iki durum:
  `band_from < flag_at` iken injection cevabı (`flag`'e yükseltir) ve `action: block` araçta
  teyitsiz skor (`block`'a yükseltir).
- `ScanVerdict.corroborated` ve `maskedText` skor yolundan okunur, geri beslenmez.
- Hakem metni politikanın maskelediği hâldir: `pii.enabled: false` iken (ya da `servers.<ad>.pii.enabled:
  false`) maskeleme yoktur ve hakem ham metni görür; ADR-012 m.7'nin "ham metin asla gitmez"i loopback
  hakemde bu durumda tutmaz. **Kullanıcı kararı (2026-11-17):** maskeleme kapalıyken uzak hakem
  (`allow_remote: true` ya da loopback dışı uç nokta) açılışta `EXIT.policy` (3) ile durur
  (`preflight.ts`; `wrap`, `serve`, `validate`); loopback hakem maskesiz çalışır ve README bunu yazar.
  Bench'in `--allow-remote`'ı yalnız maskeli sentetik korpus gönderir.
- Audit'te çok öğeli çağrı: `judge` kararı belirleyen (yoksa hakemin yükselttiği, yoksa cevapladığı) öğenin
  kendi `score`/`tier1Action`/`outcome`/`effect`'ini taşır; birden çok öğe hakemden geçtiyse `judge.items`
  hepsini listeler. Son eylem = çağrı düzeyi `tier1Action` ile her öğede `applyJudge`'ın en kötüsü.
  `judge_escalated` yalnız hakem çağrının eylemini kötüleştirdiğinde basılır.
- `reasoning_effort`'u tanımayan sunucu için `omit`; reddeden sunucu her çağrıyı `http_<n>` yapar,
  yeniden deneme ya da tahmin yoktur.
- `bench/judge/model-*.md` `.gitignore`'da; yalnız `distribution.*` commit'lenir. Bench'in bayraksız
  varsayılanları ürününkiyle aynı (şemadan okunur).
- Hakem `RuntimeDeps.judge`'dır, `Ports`'a girmedi (o arayüz donuk). `judge.enabled` iken `judge`
  verilmemişse `buildGates` fırlatır.
- `@tunedness/mcpguard` indeksi `buildJudge`, `LimitedJudge`, `OpenAiChatJudge`'u dışa açıyor
  (bench kullanıyor). `bench` artık `@tunedness/mcpguard`'a bağlı (private).
- Changeset `minor` (`tier2-judge.md`).

---

## Faz 23 — Telemetri: `traceparent` ve syslog checkpoint sink'i (bitti)

İki küçük P1. `@opentelemetry/*` ve harici syslog kütüphanesi ağaca girmedi (ADR-007,
`discipline.test.ts`); ikisi de elle yazıldı.

```
packages/core/src/domain/events.ts        TraceContext, SecurityEvent.trace? (eklemeli, isteğe bağlı)
packages/core/src/policy/schema.ts        audit.syslog { target, facility } (+ guardpolicy.v1.schema.json üretildi)
packages/cli/src/telemetry/otlp.ts        parseTraceparent; log kaydına traceId/spanId
packages/cli/src/telemetry/syslog.ts      RFC 5424 biçimi, parseSyslogTarget, SyslogCheckpointSink
packages/cli/src/telemetry/sink.ts        checkpointSinkFor (stderr | syslog | none)
packages/cli/src/runtime.ts               CallContext.trace; istek _meta'sından okunur, olaya yazılır
packages/proxy/src/http-gateway.ts        GatewayCallInput.traceparent (HTTP başlığı, ham)
packages/cli/src/commands/{wrap,serve,validate}.ts, preflight.ts   sink seçimi; syslog reddi kalktı
```

**`traceparent`.** Tek ayrıştırıcı var: `parseTraceparent` (`packages/proxy/src/remap.ts`). ADR-006
merdiveninin ilk basamağı (`traceIdOf`) ile telemetri aynı fonksiyonu kullanıyor; böylece bir trace id'yle
adlandırılmış oturum, o trace'i taşımayan bir kayıtla karşılaşmıyor. Biçim W3C'ye göre: küçük harf hex,
sürüm `00` tam dört alan, `ff` yasak, sıfır `trace-id`/`parent-id` geçersiz, sonraki sürümler ilk dört alanından
okunur, 512 karakter üst sınır. `_meta.traceparent` başlıktan önce gelir (merdivenle aynı sıra). Geçersiz değer
yok sayılır, olay yine yayılır, hiçbir yerde fırlatılmaz. `spanId` çağıranın span'idir (`parent-id`): kayıt onun
altında durur. Trace context yalnız korelasyondur; hiçbir kararı değiştirmez ve audit kaydına girmez (zincir
biçimi değişmedi). **Davranış değişikliği:** merdivenin trace basamağı eskiden yalnız trace-id'ye bakıyordu;
sıfır span-id'li, `ff` sürümlü ya da bozuk flag'li bir `traceparent` artık oturumu adlandırmıyor, bir alt
basamağa düşüyor.

**Syslog.** Politika: `audit.checkpoint_to: syslog` + **zorunlu** `audit.syslog.target` (örtük varsayılan yok;
yoksa `validate` ve açılış `EXIT.policy` ile durur ve üç biçimi örnekler) ve isteğe bağlı `audit.syslog.facility`
(varsayılan `authpriv`). Hedef biçimleri: `udp://127.0.0.1:514`, `tcp://logs.example.com:514`,
`unix:///run/mcpguard/syslog.sock` (port verilmezse 514). Satır: `<PRI>1 <UTC zaman> <host> mcpguard - audit_checkpoint - <JSON>`;
MSG stderr'e giden JSON'un kendisi (öneksiz), tek satıra indirilir, karakter bölmeden 2048 bayta kesilir.
TCP ve unix'te mesajlar satırla ayrılır (RFC 6587 non-transparent).

**Teslim ve hata davranışı (taşımaya göre, kodla birebir).** Bir hata çağrıyı durdurmaz ya da geciktirmez;
ama hiçbir yolda sessiz geçmez: her biri `checkpoint_error` olarak stderr'e (`code`, `message`) ve
`security_event`'e (`kind: audit_checkpoint`, `action: checkpoint_failed`, `evidence: ["syslog.<kod>"]`) yazılır;
telemetri kapalıysa yalnız stderr.
- **UDP: teslim garantisi yok.** Dinleyici yoksa checkpoint kaybolabilir ve uzak bir hedefte bunu bilmenin yolu
  yoktur. Soket *bağlıdır* (`connect`), bu yüzden yerel yığının öğrendiği şey (loopback'te ve çoğu LAN'da ICMP
  port-unreachable → `ECONNREFUSED`, adres çözümleme hatası, `send` hatası) hata olarak döner ve raporlanır.
  Denetim için `tcp://` ya da `unix://` kullanın.
- **TCP ve unix:** bağlantı reddi, bağlantı zaman aşımı (5 sn), yazma hatası ya da dolmuş kuyruk (64 KiB)
  raporlanır; bağlantı kurulamadığında bekleyen her checkpoint için ayrı bir rapor çıkar. Sonraki checkpoint
  yeniden bağlanır; başarısız olan yeniden denenmez.
- Sink kapatıldıktan sonra gelen ya da biçimlenemeyen checkpoint da raporlanır. Sink süreci canlı tutmaz.
- **Hiçbir sink hatası süreci çökertmez.** Soket callback'leri ve olay işleyicileri istisna fırlatmaz; her hata
  gerçek nedeniyle (`ENOTFOUND`, `ECONNREFUSED`, `EPIPE`, `ENOENT`, …) raporlanır. Hata sonrası ölü soket atılır;
  **yeniden deneme bir sonraki checkpoint'te** yeniden çözümleme ve bağlanmadır (zamanlayıcı ya da döngü yok).
  Bağlantı kurulurken (UDP) en çok 16 checkpoint bekler, fazlası düşürülür ve raporlanır; UDP bağlantı kurma
  süresi de 5 sn ile sınırlı. Kaybolan her checkpoint en az bir kez raporlanır.

**Devralan kişiye.**
- **`unix://` hedefi stream soketidir, `/dev/log` değil.** Node datagram unix soketi açamaz;
  Linux ve macOS'ta `/dev/log` datagram'dır. Yerel syslogd'ye ulaşmanın yolu loopback TCP ya da UDP
  dinleyicisidir (`imtcp`/`imudp`); `unix://` yalnız stream dinleyen bir alıcı (ör. syslog-ng `unix-stream`) içindir.
- `checkpointFailureReporter` (`telemetry/sink.ts`) iki çıktıyı birden verir; `wrap` ve `serve` aynısını bağlar
  (`serve`'de olay `serverName: '*'` ve kendi oturum ULID'i altında durur).
- PROCID `-` (nil): süreç bilgisine yalnız `main.ts` dokunabilir (`discipline.test.ts`).
- Dosya listesinin dışında dokunulanlar: `packages/core/src/domain/events.ts` ve `index.ts` (olaya isteğe
  bağlı `trace`), `packages/proxy/src/http-gateway.ts` (başlığı bağlamaya taşımak için). İkisi de eklemeli.
- Mevcut açık (bu fazın değil): `OtlpTelemetrySink` yalnız 32 kayıt dolunca flush ediyor; zamanlayıcı ya da
  kapanışta flush yok. Düşük hacimde olaylar collector'a uzun süre ulaşmayabilir.
- Unix soket testi, soket bağlamaya izin vermeyen bir ortamda (kilitli sandbox, `EPERM`) açıkça atlanır.

---

## Faz 29 — Audit zinciri süreçler arasında sürer (bitti)

`AuditWriter` `resumeFrom` alıyordu ama `wrap` da `serve` de onu geçirmiyordu: her süreç zinciri
`GENESIS_HASH`'ten yeniden başlatıyor, aynı dosyaya yazan ikinci oturum `audit verify`'ı sahte bir
"kurcalandı" alarmına düşürüyordu. ADR-004'ün 2026-11-22 eki bunu düzeltir.

```
packages/cli/src/audit-writer.ts       readChainTail(path): dosyanın son kaydı; AuditWriter'a resumeFrom olarak verilir
packages/cli/src/commands/wrap.ts      writer kurulumu: resumeFrom: readChainTail(yol)
packages/cli/src/commands/serve.ts     aynısı
packages/core/src/audit/chain.ts       recordHashHolds(kayıt): tek kaydın kendi hash'i tutuyor mu (yeni dışa açılan yardımcı)
```

### Davranış

- **Dosya yok ya da boş:** genesis'ten başlanır (eski davranış). Dosya bu aşamada oluşturulmaz.
- **Son kayıt sağlam:** `{ seq, head } = { son.seq, son.hash }`; yeni kayıt `seq + 1` ve `prevHash = head` taşır.
  Checkpoint sayacı devam eden `seq`'e bağlı (`checkpointEvery` dosyadaki kayıt sayısına göre düşer, sürecin
  kendi sayısına göre değil).
- **Son satır devam ettirilemiyorsa açılış `EXIT.integrity` (5) ile durur** ve dosyaya dokunmaz: yarım satır
  (sonunda `\n` yok), JSON olmayan satır, kayıt biçiminde olmayan JSON (`seq` negatif/tam sayı değil, `hash` 64 hex
  değil), kendi hash'i tutmayan kayıt, boş son satır, 4 MiB'tan uzun son satır. Mesaj `audit verify <yol>` ile
  incelemeyi ve dosyayı taşıyıp/arşivleyip yeniden başlamayı (yeni log = yeni zincir) söyler. Hata `wrap`/`serve`
  süreci kurulmadan önce, upstream başlatılmadan ve port açılmadan fırlar; `wrap`'te stdout'a bir şey yazılmaz.
- Dosya okunamıyorsa (`ENOENT` dışı: izin, dizin vb.) `EXIT.runtime` (70).
- Okuma dosyanın sonundan 64 KiB'lık parçalarla geri gider; maliyet son satırın boyutudur, dosyanınki değil.
- Zincir hash'i, kayıt biçimi, `verifyChain`, `checkpointOf` ve `audit verify` değişmedi; eski log'lar geriye uyumlu.

### Doğrulama

Birim: `audit-writer.test.ts` (ardışık oturumlar, sıfır kayıtlı oturum, checkpoint sayacı, yok/boş dosya, son kayıt,
parça sınırını aşan satır, yarım/JSON olmayan/kayıt olmayan/hash'i tutmayan/boş/aşırı uzun son satır, hepsinde dosya
baytı değişmez, dosyanın ortasındaki bozukluğu `audit verify`'ın bulması). Süreç düzeyi:
`commands/audit-continuity-process.test.ts` (gerçek `wrap` ve `serve`, derlenmiş ikili: iki süreç → `audit verify`
"intact" ve exit 0; yarım son satırla açılış 5 ile durur, dosya baytı aynı).

### Bilinmesi gerekenler

- Yalnız **son kaydın** kendi hash'i doğrulanır; tüm zincirin yürünmesi `audit verify`'ın işidir (büyük dosyada açılışı
  yavaşlatmamak için). Ortadaki bir bozukluk açılışı durdurmaz, `audit verify` onu bulur.
- **İki süreç aynı anda** aynı dosyaya yazarsa zincir hâlâ çatallanır: her süreç açılışta gördüğü son kayıttan
  devam eder ve araya girenleri bilmez. Bu faz süreçler *ardışık* olduğunda sürekliliği kurar; eşzamanlı yazarlar için
  dosya kilidi yoktur (ayrı audit dosyası kullanılmalı). *Kapandı: kapanış planı Faz 02 tek yazar kilidini getirdi.*
- `recordHashHolds` core'a eklemeli bir dışa açma; hash hesabı `verifyChain`'inkiyle aynı iç fonksiyondur.

---

## Faz 30 — `wrap` stdin EOF'ta kapanır (bitti)

`(printf '<mesajlar>') | mcpguard wrap -- node echo-server.mjs` çıkmıyordu: `wrap` ve upstream çocuğu açık kalıyordu.
Faz 24 ve Faz 29 review'larında iki ayrı ajan gözlemişti.

```
packages/proxy/src/stdio-wrap.ts                         stdin sonunu izler; bekleyen istekleri boşaltır; upstream'i kapatır ve bekler; upstream ölümünü yakalar
packages/cli/src/commands/wrap.ts                        çıkış kodu: upstream öldüyse EXIT.runtime, istemci çıktıysa EXIT.ok
packages/cli/src/commands/wrap-stdin-eof-process.test.ts gerçek süreç, derlenmiş ikili: EOF ve upstream ölümü (yeni)
.changeset/wrap-stdin-eof.md                             patch notu (yeni)
```

### Yeniden üretim ve kök neden

İki era'da da yeniden üretildi (`legacy`: `initialize` + `notifications/initialized` + `tools/call`; `modern`:
`server/discover` + `tools/call`, stdin'i kapat): yanıtlar geliyor, süreç `timeout 10`'a takılıyor (exit 124).
Kök neden `@modelcontextprotocol/server`'ın `StdioServerTransport`'unda: yalnız stdin'in `data` ve `error`
olaylarını dinliyor, `end`'i hiç dinlemiyor. stdin kapanınca transport kapanmıyor, `serveStdio` ve bridge
bundan haberdar olmuyor, `OpeningObserver.closed` hiç çözülmüyor ve `runWrap`'in `await wrap.closed`'ı
sonsuza bekliyor. Süreci ayakta tutan upstream çocuğunun boruları. Çocuk yoksa (istemci hiçbir şey
söylemeden stdin'i kapatırsa) olay döngüsü boşalıp Node "unsettled top-level await" ile 13 ile çıkıyordu.
SDK istemcisiyle sorun görünmüyordu çünkü `close()` çocuğu doğrudan sonlandırır.

### Davranış

- `wrapStdioServer`, kendi stdio taşıyıcısını kurduğunda (`transport` verilmemişse) girdi akışının (`input`,
  varsayılan `process.stdin`) `end`/`close` olaylarını dinler. Verilen bir `transport`'un kapanışı o transport'un işidir.
- EOF'ta istemcinin gönderdiği ama henüz yanıtlanmamış istekler `drainTimeoutMs` (varsayılan 10 sn) kadar beklenir;
  süre dolarsa kaç isteğin yanıtsız kaldığı stderr'e yazılır ve kapanır. `notifications/cancelled` alınan istek beklenenlerden düşer.
- Kapanış mevcut yolu izler: downstream transport kapanır, bridge'in `onclose`'u upstream `Client`'ı kapatır. SDK'nın
  stdio istemcisi çocuğun stdin'ini kapatır, 2 sn bekler, `SIGTERM` yollar, 2 sn bekler, `SIGKILL` yollar.
  `WrapHandle.close()` artık bu kapanışın bitmesini bekler (açılmış her upstream için tek, paylaşılan kapanış sözü):
  çıkış kodu çocuk durmadan raporlanmaz.
- `runWrap` EOF'ta `EXIT.ok` ile döner.
- **Upstream kendiliğinden ölürse:** önceden `wrap` ayakta kalıyordu (ve yalnız stdin biterse, 13 ile çıkıyordu).
  Şimdi upstream `Client`'ının `onclose`'u, kapanışı biz başlatmadıysak, oturumu sonlandırır: bekleyen yanıtlar boşaltılır,
  stderr'e `{"event":"error","message":"the wrapped server closed its connection; ending the session"}` yazılır ve `wrap`
  `EXIT.runtime` (70) ile çıkar. Yeni: `WrapHandle.endedBy()` (`'client' | 'upstream' | undefined`).
- Audit: kayıtlar eşzamanlı (`appendFileSync`) yazılıyor, kapanışta boşaltılacak tampon yok. `runWrap` oturum biterken
  (`finally`, `endedBy` ne olursa olsun, `wrap.close()`'dan sonra) zincir başını son checkpoint olarak yayınlar:
  `{event:'audit_checkpoint', seq: count-1, head}`, `AuditWriter.record`'unkiyle aynı biçim, aynı sink
  (`audit.checkpoint_to`). Bu süreç hiç kayıt yazmadıysa ya da son kaydı zaten periyodik checkpoint taşıdıysa
  (`count % checkpoint_every === 0`) yazılmaz. Checkpoint sink'i artık `wrap.ts`'te değişkende tutuluyor (`AuditWriter`
  ve kapanış aynı örneği kullanır). Önceden `checkpoint_every` dolmadan biten oturum (varsayılan 100) hiç checkpoint
  yayınlamıyordu: son kayıtların kesilmesi `audit verify` ve dışarıdaki head'le yakalanamıyordu.
- `StdioServerTransport`'un ve `end`/`close`'un birlikte tetiklediği kapanış tek sefer koşar (`endDownstream` paylaşılan söz).

### Doğrulama

`wrap-stdin-eof-process.test.ts` (12 test; 5'i son checkpoint: varsayılan 100'e varılmadan yayın, `checkpoint_every: 1`'de tekrar
yok, önceki süreçten devralınan sayımla seq/head dosyanın zincir başı, kayıtsız oturumda yok, UDP syslog dinleyicisine ulaşma)
ve `proxy/src/stdio-wrap.test.ts` (3 test: yanıtlanmayan istekte sınırlı bekleme ve tek rapor, `notifications/cancelled`'ın
beklemeyi bitirmesi, bekleyen yokken anında kapanış). Process testi: her era için EOF → exit 0, iki yanıt da gitti, çocuk ölü, `audit verify` "intact";
her era için EOF'u yok sayan çocuk (preload ile canlı tutulur) zorla durdurulur; sessiz EOF → exit 0 ve çocuk hiç başlamaz;
her era için upstream ölümü → exit 70, stdin açık kalsa da. Düzeltme geri alındığında 7 testin 7'si kalır. Son kayıtlı test
sayısı 1598 geçti, 3 atlandı (76 dosya).

### Bilinmesi gerekenler

- *(Kapandı: kapanış planı Faz 03 sinyalde temiz kapanışı, Faz 02 `serve`'ün son checkpoint'ini getirdi; aşağıdaki üç madde o günün durumudur.)*
- `wrap` SIGINT/SIGTERM'e hâlâ varsayılan Node davranışıyla yanıt verir (`onShutdown` bağlı değil): süreç hemen ölür ve
  çocuk yalnız stdin'inin kapanmasıyla durur; stdin EOF'unu yok sayan bir çocuk sahipsiz kalabilir. Bu faz yalnız stdin EOF'unu ve
  upstream ölümünü kapsadı.
- `serve` kapanışta son checkpoint yazmıyor (`serve.ts` bu fazın `Dokunulmayacak` listesinde); aynı boşluk orada duruyor.
- Yarıda kesilen bir `tools/call` (drain süresi dolmuş ya da upstream hatasıyla biten) audit'e yazılmıyor; kayıt `runtime.ts`'in yanıt
  yolunda yazılıyor. Bu fazdan önce de böyleydi, ayrı iş.

## Faz 28 — Plan kabul senaryosu: tarball'larla uçtan uca `wrap` + `serve` (bitti)

`npm run e2e:acceptance` (`scripts/e2e-acceptance.mjs`) paketleri `pack:smoke`'la aynı yoldan paketler, boş bir dizine
`--offline` kurar (cache `npm run pack:warm` ile ısıtılmış olmalı; ağa çıkmaz) ve **kurulu** `mcpguard`'ı gerçek MCP
sunucularına karşı koşar. Sürücü istemci de kurulu paketlerin bağımlılığındaki SDK'dır; arkadaki sunucular deponun test
fixture'larıdır (`packages/cli/src/testing/fixtures`). Her adım tek satır `PASS`/`FAIL` basar; bir FAIL'de çıkış kodu 1'dir.

Dört koşum ve her birinde aynı kontroller: `wrap` (kimlik `--identity`), `serve` tek sunucu (legacy ve modern era,
kimlik bearer token) ve `serve` iki sunucu (`servers.<ad>.upstream`, token):

- (a) iki aile injection içeren araç sonucu `block` olur ve audit'te `inj.*` bulgusuyla `block` kaydı görünür;
- (b) sonuçtaki TC kimlik no ve e-posta maskelenir; ham değer hiçbir audit kaydında yoktur;
- (c) `servers.<ad>.roles`: rolü uymayan kimlik reddedilir (`deny`, `servers.<ad>.roles` bulgusu, kimlik basamağı `flag` ya da
  `token`, `exact: true`), uyan geçer. İki sunuculu koşumda roller çaprazdır (alpha `admin`, beta `reader`);
- (d) tanımı değişen sunucu halt'a düşer (yalnız o sunucu), eşleşen listeye dönmesi halt'ı kaldırmaz (`steady` manifest'in pin'le eşleştiğini
  taze bir süreçte `lock --diff`, canlı fixture'ın ona döndüğünü ack dosyası doğrular), `lock --accept` (`--server <ad>`) kaldırır;
- audit: koşumun bıraktığı zincir `mcpguard audit verify` ile sağlam çıkar (`wrap`'te iki ayrı sürecin yazdığı zincir,
  Faz 29), bir kaydı değiştirilmiş kopya exit 5 verir.

Yeni fixture `rugpull-server.mjs`: manifest'i dışarıdan, `--control` dizinindeki bir dosyayla `steady` ↔ `pulled` değiştirilebilen
stdio sunucu. Değişiklik araç çağrısıyla değil dosyayla yapılır, çünkü halt'taki sunucuya araç çağrısı gitmez ve senaryo
halt'tayken manifest'i eski haline getirmek zorundadır.

Betik başlattığı her süreci (wrap, serve, onların çocukları) FAIL, çökme, zaman aşımı (300 sn) ve SIGINT/SIGTERM dahil her çıkışta
durdurur; durdurma başladıktan sonra yeni süreç başlatmaz. Fixture'lar pid'lerini kontrol dizinine yazar; zarif kapanıştan sonra
hâlâ yaşayan varsa SIGKILL'lenir ve `FAIL cleanup` basılır. CI'da `pack:smoke`'tan sonra bir adım olarak koşar.

### Bilinmesi gerekenler

- E-posta tanıyıcısı dokümantasyon alan adlarını (`example.com/org/net`, `.test`, `.invalid`, `.localhost`) bilerek maskelemez;
  senaryo bu yüzden başka bir alan adı kullanır.
- `wrap` kimlik başına ayrı süreçtir ve iki süreç aynı audit dosyasına aynı anda yazarsa zincir çatallanırdı (Faz 29; kapanış planı Faz 02'den beri ikincisi kilitle 70 ile reddedilir); senaryo
  `wrap` süreçlerini art arda açar.

---

## Kapanış ve sağlamlık planı — Faz 02–06 (bitti)

v0.2.0 sonrası kapanış planı (`.ssot/plans/2026-11-22-kapanis-saglamlik/`). Karar: ADR-004'ün 2026-11-22 ve
2026-11-23 ekleri. Her fazın kod commit'i ve tam raporu plan dizininde; burada devralan kişinin bilmesi gerekenler.

### Faz 02 — Audit yaşam döngüsü

Bir audit dosyasına aynı anda tek süreç yazar. Yazar, zincir kuyruğunu okumadan önce `<audit.path>.lock` dosyasını
dışlayıcı olarak oluşturur; dosya pid, başlangıç zamanı ve hostname taşır.

```
packages/cli/src/audit-writer.ts      kilit (openAudit), türetilmiş wrap yolu, resolveAuditPath, finalCheckpoint
packages/cli/src/commands/wrap.ts     yolu ve kilidi açar; ad yoksa komuttan türetilmiş yol
packages/cli/src/commands/serve.ts    kilit; kapanışta son checkpoint
packages/cli/src/commands/audit.ts    `audit verify|show` --server <ad> ya da tek aday
```

- **Canlı kilit:** aynı hostname'de pid çalışıyorsa açılış `EXIT.runtime` (70) ile durur, dosyaya dokunulmaz, zincir bozuk
  sayılmaz (`EXIT.integrity` değil). Mesaj çıkış yolunu söyler (kendi `--name`, farklı komut, ya da kilidi sil).
- **Ölü pid:** kilit devralınır; stderr'e `audit_lock_taken_over` ve `security_event` (`kind: audit_checkpoint`,
  `action: lock_taken_over`, `evidence: ['audit.lock']`). Devralma `<kilit>.takeover` kuyruğunda tek süreçle yapılır.
  Kilit kendi pid'imizi taşıyorsa ve bu süreç onu tutmuyorsa eski sayılır (yeniden başlatılmış container).
- **Başka hostname:** canlılık bilinemez; açılış 70 ile durur ve kilidin elle silinmesini söyler, kendiliğinden devralmaz.
- Kilit normal kapanışta silinir; `audit.enabled: false` iken kilit yoktur.
- **Varsayılan yol süreç başınadır** (`audit.path` verilmemişse; şemada varsayılansız): `wrap --name <ad>` →
  `.mcpguard/audit-<ad>.jsonl` (ad `[^A-Za-z0-9._-]` → `_`, 64 karakter; ad değişirse sonuna `-<hash8>`, bkz. Faz 08), adsız `wrap` →
  `.mcpguard/audit-<taban>-<hash8>.jsonl` (taban: komutun ya da başlatıcıysa ilk betik argümanının taban adı; `hash8`: tam
  argv'nin sha256'sının ilk 8 hex karakteri; yol açılışta stderr'e yazılır), `serve` → `.mcpguard/audit.jsonl`.
  Türetme yalnız dosya adını etkiler; sunucu adı kural ve kayıtlarda `server` kalır. Açıkça verilmiş ortak yolda kilit sert reddeder.
  `init` şablonu yolu yazmaz, varsayılanı yorum olarak gösterir.
- `serve` kapanışta `wrap` gibi son `audit_checkpoint` satırını yayınlar (`AuditWriter.finalCheckpoint()`).
- `audit verify|show`: `--server <ad>` (adlı wrap'in logu), yol argümanı, ya da `.mcpguard/` altında tek log varsa bayraksız.

### Faz 03 — `wrap` sinyalde temiz kapanır

İlk SIGINT/SIGTERM: cevap bekleyenler boşaltılır (en fazla drain zaman aşımı, 10 sn), upstream child nazik → zorla
durdurulur, son checkpoint yayınlanır, kilit bırakılır, çıkış 0. İkinci sinyal child'ı SIGKILL'ler ve bekleyen çağrının
beklemesini de bitirir; sonraki sinyaller no-op (dinleyiciler her istekte yeniden kurulur, Node varsayılanına düşülmez).
`WrapHandle` geriye uyumlu genişledi: `drain()` ve `kill()` (`close()` aynı). `kill()` ile öldürülen child `endedBy`'ı
`'upstream'` yapmaz, yani zorla durdurma `EXIT.runtime` olmaz. Gerçek süreç testleri `wrap-stdin-eof-process.test.ts` içinde.

- Sinyal kilitten önce (`wrap.ts` `openAudit`) gelirse varsayılan kapanış olur, geride iz kalmaz. Kilit alındıktan sonra ama
  `stopRequests` kurulmadan gelirse (`wrap.ts` `openAudit` ile `stopRequests` çağrısı arası: judge ve kapıların
  kurulumu; upstream bu pencerede başlatılmaz, `stopRequests` onu başlatan `wrapStdioServer`'dan önce kurulur) varsayılan
  kapanış kilidi bırakır; sonraki açılış ölü pid'i devralır.
- Üçüncü ve sonraki sinyaller hiçbir şey değiştirmez; süreç Node varsayılanıyla ölüp çocuğu sahipsiz bırakmaz.
- `kill()` yalnız doğrudan child'a sinyal gönderir; `npx` gibi sarmalayıcıların torunları bu yoldan durmaz (öncesinde de böyleydi).
- Changeset: Faz 08'de eklendi (`.changeset/wrap-signals.md`, `patch`).

### Faz 04 — Yarıda kesilen `tools/call` audit'e yazılır

`onCall`'da `forward()` ya da sonraki tarama/judge adımı hata atarsa çağrı izsiz kalmaz: `kind: tool_call`,
`action: error`, `findings: ["call.<neden>"]` (`cancelled | timeout | connection_closed | upstream_error |
forward_failed | scan_failed`), `maskedContent: {"reason":"..."}` ve boş içeriğin anahtarlı parmak izi. Ayrıca
`security_event` (`kind: call_interrupted`, `action: error`) ve stderr'e `call_interrupted` gider. Hata mesajı yazılmaz;
özgün hata istemciye aynen döner. Audit kaydı önce yazılır; stderr/telemetri hataları ayrı adlarla bildirilir
(`telemetry_emit_failed`, `notify_failed`), audit yazımının kendi hatası `audit_write_failed`.

```
packages/cli/src/runtime.ts           onCall: kesilen çağrıyı kaydeder
packages/core/src/domain/events.ts    SecurityEventKind'e `call_interrupted` (toplamsal union)
packages/core/src/audit/record.ts     yorum
```

- İstemci iptali SDK'da `REQUEST_TIMEOUT` koduyla gelir; zaman aşımı daima `data` taşıdığından `data`'sız olan `cancelled`,
  `data`'lı olan `timeout` yazılır. `connection_closed` hem upstream bağlantısının kopmasını hem çağıranın kendi
  bağlantısının kapanmasını kapsar.
- Kayıt biçimi, zincir hash'i ve `audit verify` değişmedi; `action` düz `string` olduğundan eski loglar geçerli kalır.
- ADR'lik: audit `action` kapalı küme değil; `error` yeni değer, neden `findings` içinde `call.<neden>`.
- **Kapsam dışı:** `onRead` (`resources/read`) aynı boşluğa sahip; kesilirse audit'e yazılmaz.
- Core için changeset `minor`.

### Faz 05 — Gateway istek URL'i `Host`'tan kurulmaz

`node-http.ts` istek URL'ini soketin bağlı olduğu adresten kurar (IPv6 köşeli parantezli); `Host` başlığı aynen başlık kalır ve
gateway'in host doğrulaması onu denetler. Önceden `Host: h:port/mcp/x#` yönlendirilen yolu istek hedefinden ayırabiliyordu
(14 Kasım planı güvenlik incelemesi). URL kurulamayan `Host` artık transport'ta 400 değil, host doğrulamasında 403 ile reddedilir.
`//host` biçiminde bir hedef yol olarak kalır. Gateway yalnız `url.pathname` kullanır. Testler: `packages/proxy/src/node-http.test.ts`.
SDK doğrulayıcısı `Host: 127.0.0.1:PORT/mcp/b#` değerini hostname'e indirgeyip kabul eder; yönlendirme etkilenmediği için
bu faz o sertleştirmeyi yapmadı.

### Faz 06 — Sweep testinin zaman aşımı payı

`bench/src/injection/sweep.test.ts` axis testi artık korpusun her 8. öğesini tarar (31 nokta × tam korpus ~2,1 sn → ~0,27 sn;
korpus 700 öğe: 12 pozitif ×25, 10 negatif ×40). Coverage ve yük altında 5 sn vitest zaman aşımına düşme riski kapandı.
Latency/injection eşikleri ve kapı değişmedi; tam korpus kapısı `bench:injection` results diff'idir. Baseline'da hata bu
makinede yeniden üretilemedi (2,1 sn); düşüş daha yüklü ortamda görülüyordu, bu yüzden iyileşme süre payıyla kanıtlandı.

### Bilinmesi gerekenler

- Kilit tek host içindir. Paylaşılan volume'da replica başına ayrı `audit.path` verilmeli; yeniden oluşturulan container
  (hostname değişir) elle silinecek kilit bırakır.
- Takeover kuyruğu (`<kilit>.takeover`) bir çökmeyle artakalırsa: sahibi aynı host'ta ölüyse kendiliğinden silinir ve devralma
  sürer; başka host'a aitse ya da okunamıyorsa hemen, sahibi yaşıyor görünüyorsa ~2 sn bekledikten sonra ret ve elle silme ipucu çıkar.
- Çökme ile açılış eşzamanlı çakışırsa kilit devralma temizliği atomik değildir; çok düşük olasılıklı çatal `audit verify`
  ile yakalanır. Kullanıcı kararıyla kabul edildi.
- Eski `.mcpguard/audit.jsonl` kullanan `wrap` kurulumları yeni yolda yeni zincir başlatır; eski dosya yol verilerek doğrulanır.
- `audit verify --server` türetilmiş (adsız) log'u bulmaz; birden çok log varsa yol verilir (hata mesajı listeler).
- Kilit devralma için ayrı bir `SecurityEventKind` yok; istenirse core `events.ts` ve OTLP eşlemesiyle ayrı iş.
- Paralel koşan fazlarda vitest coverage dizini çakışır; kapıyı eşzamanlı koşarken `--coverage.reportsDirectory` ayrı verilmeli.

---

## Kapanış planı — Faz 08: QA spec boşlukları (bitti)

Plan sonu QA'nın bulduğu dört spec boşluğu, kullanıcı kararlarıyla (2026-11-24) kapatıldı. Karar: ADR-004 ve ADR-011'in
2026-11-24 ekleri.

```
packages/cli/src/commands/serve.ts      sinyal açılışın başında bağlanır; yoklama sinyalle yarıştırılır; spawn hatası 70
packages/proxy/src/upstream.ts          connectUpstream `signal`; SharedUpstream.close() açılmakta olan bağlantıyı bırakır
packages/proxy/src/http-gateway-kill.test.ts, testing/lifecycle-upstream.mjs   kill(): yalnız canlı child'a SIGKILL
packages/proxy/src/http-gateway.ts      kapanış sinyali SharedUpstream'e ve her openLegacy bağlantısına geçer; kapanış açılmakta olanları bekler; `kill()`
packages/cli/src/main.ts, io.ts        `CliContext.exitSoon`: komut istenen kapanışı bitirince süreci 1 sn sonra bitirir
packages/cli/src/audit-writer.ts        wrapAuditFileName: ad değişirse sonuna sha256'sının ilk 8 hex'i
packages/cli/src/commands/audit.ts      yalnız yardım metni ve ipucu (çözüm resolveAuditPath'ten, kural aynı)
```

- **Açılış sinyali.** `serve` SIGINT/SIGTERM'i `onShutdown` ile argüman doğrulamasından hemen sonra, kilit alınmadan ve
  upstream başlatılmadan önce bağlar. Era yoklaması (`gateway.probe()`) sinyalle yarıştırılır: sinyal gelirse
  `shutdown_requested` yazılır, listener ve gateway kapatılır, `finally` zinciri son checkpoint'i yayınlar ve kilidi
  bırakır, çıkış 0. Sinyal yoklamadan önce gelmişse yoklama hiç başlatılmaz.
  Kök neden: stdio upstream'in era yoklaması SDK'da `server/discover` için *kardeş bir süreçte* yapılır ve Client henüz
  transport'a sahip değildir; `client.close()` o sırada hiçbir şeye ulaşmaz. Yoklamayı durduran şey transport'un kendi
  `close()`'udur (SDK bunu "çağıran kapattı" diye yorumlayıp kardeşi SIGTERM → SIGKILL ile toplar). `connectUpstream` bu
  yüzden `signal` alır ve abort'ta hem transport'u hem client'ı kapatır; `SharedUpstream.close()` açılmakta olan bağlantı
  için sinyali tetikler. Bağlantı sinyalden önce açılmışsa eski yol (kapat) geçerlidir.
- **Kapanış sınırı (ADR-004 eki, 2026-11-24).** `serve` her sinyalde dinleyiciyi yeniden bağlar ve `wrap`'teki gibi aynı emit'in
  birden çok dinleyiciye ulaşmasını tek istek sayar (yalnız ilki yeniden bağlar: dinleyiciler çoğalmaz). Upstream'leri durdurma
  ilk sinyalden en çok 10 sn (`SHUTDOWN_DEADLINE_MS`); ardından son adımlar (son checkpoint denemesi, kilit bırakma, telemetri
  flush'ı: en çok ~3 sn) birkaç sn daha sürebilir. Süre dolarsa ya da ikinci sinyal gelirse (`StopRequest.hurry`)
  `shutdown_forced` yazılır, `gateway.kill()` kendi başlattığı stdio child'ları SIGKILL'ler (bitmesi en çok 1,5 sn beklenir),
  `finally` zinciri son adımları yapar, `CliContext.exitSoon` (main.ts: 1 sn sonra `process.exit()`, `unref`'li zamanlayıcı)
  süreci bitirir; çıkış kodu 0 (kapanış istendi). Üçüncü ve sonraki sinyaller bir şey değiştirmez.
  Oturumu düşen (`DELETE`, boşta kalma, upstream ölümü) legacy upstream'inin child'ı SDK'nın adımlarıyla (2–4 sn) kapanır;
  `onDrop` child'ı kapanıştan önce not eder ve oturumu `leaving` kümesine alır, gateway `close()` bunları hemen kapatmaya başlatır
  (cevap bekleyen oturumun grace süresi atlanır) ve en çok 8 sn bekler; `kill()` onlara da ulaşır. Önceki halde `serve_stopped`
  hemen yazılıyor, `exitSoon` merdiveni yarıda kesip child'ı yetim bırakıyordu (tur 5 bulgusu).
  `gateway.kill()` yalnız hâlâ çalışan child'lara gönderir. `ConnectOptions.track` iki şey verir: transport kapanınca (boruları
  kapanınca; SDK `onclose`'u child'ın `close` olayında çağırır) çözülen bir promise, ve `UpstreamChild.snapshot()`: kapanıştan
  önce alınan pid ile sürecin çıkıp çıkmadığı (`exit` durumu; SDK'nın `_process` alanından defansif okunur, şekil beklenmedikse
  "çalışıyor" sayılır ve yalnız promise geçerlidir). "Çıktı" yalnız sayısal `exitCode` ya da dizgi `signalCode` ile kabul edilir; `undefined`/başka tür/okuma hatası "çalışıyor" ve öldürülür. Sarmalayıcı ölüp torun boruyu tutuyorsa transport kapanmaz ama süreç çıkmıştır:
  o pid'e sinyal gitmez. Testi `http-gateway-kill.test.ts` (doğrudan child ve `sh -c` sarmalayıcı).
- **Torun süreç.** Kapanış yalnız doğrudan child'a ulaşır. `sh -c '...; true'`, `npx` gibi sarmalayıcılarda sunucu torundur ve iki
  komutta da durmaz. Torun stdout borusunu açık tutarak event loop'u canlı tutar: `serve` buna rağmen süreci bitirir
  (`exitSoon`), `wrap` torun boruyu bırakana kadar çalışmayı sürdürebilir (`wrap.ts` bu fazda dokunulmaz). Fark ve sonuç README'de.
  `gateway.kill()` yoklamanın kısa ömürlü kardeş sürecine ulaşmaz (SDK onu ~1 sn içinde toplar; hurry sonrası bu kadar beklenir).
- `gateway.close()` açılmakta olan bağlantıların (paylaşılan modern bağlantı ve açılan legacy oturumları) bitmesini en çok
  8 sn (`ABANDON_WAIT_MS`) bekler; `serve_stopped` ve kilit bırakma upstream öldükten sonra gelir. Süre upstream'e bağlıdır:
  kardeş yoklama süreci ~1 sn, `initialize`'da takılan ~2 sn, SIGTERM'i de yok sayan ~4 sn. `openLegacy` sinyal alır; kapanış
  sırasında biten bağlantıdan oturum açılmaz. İstemci 503 almaz: dinleyici önce kapanır (`closeAllConnections`), bağlantısı kesilir.
- **Ad çevirisi.** `wrapAuditFileName(ad)`: `[^A-Za-z0-9._-]` → `_`, 64 karakter, boşsa `server`; sonuç yazılan addan
  farklıysa dosya adı `audit-<ad>-<sha256(ad)[0:8]>.jsonl` olur. Değişmeyen adların yolu (`audit-a_b.jsonl`) eskisi gibidir.
  `audit verify|show --server` aynı fonksiyonu kullanır (`resolveAuditPath`). Eşleme pratikte birebirdir. Bilinen
  istisnalar: kullanıcının başka bir adın hash'ini adın sonuna kendisinin yazması (`a_b-<hash8>`); büyük/küçük harfi ayırmayan
  dosya sisteminde (macOS varsayılanı) `Mail` ile `mail` aynı dosya olur ve ikincisini kilit reddeder (sade adların yolu
  değişmeyeceği için hash eklenmez); `wrap --name ''` kabul edilir ama `audit verify --server ''` boş değeri reddeder, o log yol
  verilerek doğrulanır (`wrap.ts` bu fazda dokunulmaz).
- **Spawn hatası.** Komut satırındaki (`serve -- <komut>`) bulunamayan ya da çalıştırma izni olmayan komut `EXIT.runtime` (70).
  Politikadaki `servers.<ad>.upstream.command` aynı durumda `EXIT.policy` (3) kalır (kullanıcı kararı, ADR-011 eki; `lock --server`
  aynı davranışı sınar). İzni olup spawn'da başarısız olan komut (`#!` satırı olmayan yorumlayıcıyı gösteren betik) kapsam
  dışı: `serve` açılır, upstream `unavailable` raporlanır. Bayrak ve politika hataları değişmedi. `wrap` zaten 70'ti.
- **Changeset'ler.** `audit-chain-continuity.md` ve `v0-2-0-p1.md` tek yazar kilidine göre düzeltildi (artık "çatallanır, kendi
  `audit.path`'ini ver" demiyor). Yeni: `wrap-signals.md` (Faz 03), `serve-startup-signal.md`, `audit-name-hash.md`,
  `serve-spawn-exit-code.md` (hepsi `patch`).
- Testler: `serve-process.test.ts` (gerçek süreç: EOF'u yok sayan ve hiç cevap vermeyen upstream, SIGTERM ve SIGINT; echo
  sunucusuyla da), `upstream.test.ts` (signal), `audit-writer.test.ts` ve `audit-lock-process.test.ts` (ad çakışması),
  `serve.test.ts` (70). Fix turu: açılan legacy oturum, `initialize`'da takılan upstream, art arda sinyaller ve
  kapanışın upstream ölmeden bitmemesi için `serve-process.test.ts`'e senaryolar.
