<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Sigma" src="brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">J-Sigma</h1>

<p align="center">
  <strong>مصرّف قواعد Sigma السيادي إلى معيار OCSF ومترجم استعلامات لـ 6 لغات ومحرك تقييم محلي بترخيص Apache-2.0</strong><br>
  خروج شبكي خارجي افتراضي <code>0.0 B</code> · استعلامات SQL مميّزة بالمعاملات وOpenSearch DSL دون نصوص Painless · <code>TypeScript</code> صارم
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="brand/assets/badge-license.svg" height="20"></a>
  <a href="package.json"><img alt="Node.js >= 22.18" src="brand/assets/badge-node.svg" height="20"></a>
  <a href="tsconfig.json"><img alt="TypeScript Strict ESM" src="brand/assets/badge-typescript.svg" height="20"></a>
  <a href="src/core/plugins/index.ts"><img alt="Dialects: 6 Built-In" src="brand/assets/badge-dialects.svg" height="20"></a>
  <a href="SECURITY.md"><img alt="WAN Egress: 0.0 B" src="brand/assets/badge-wan.svg" height="20"></a>
  <br>
  <a href="README.md">English</a> · <strong>العربية</strong> · <a href="https://github.com/J-Tech-sa/J-Sigma">GitHub</a> · <a href="https://starify.thej.sa/">الموقع الرسمي</a>
</p>

---

<div dir="rtl">

## المحتويات

- [البدء السريع وتجربة 10 ثوانٍ](#البدء-السريع-وتجربة-10-ثوانٍ)
  - [التثبيت السريع عبر npm وpnpm وnpx](#التثبيت-السريع-عبر-npm-وpnpm-وnpx)
  - [البناء والتشغيل من الشيفرة المصدرية](#البناء-والتشغيل-من-الشيفرة-المصدرية)
  - [مثال TypeScript SDK وملفات OCSF](#مثال-typescript-sdk-وملفات-ocsf)
- [موجهات جاهزة للوكلاء الذكيين](#موجهات-جاهزة-للوكلاء-الذكيين)
- [لماذا J-Sigma](#لماذا-j-sigma)
  - [مقارنة البدائل ومتى لا تستخدم J-Sigma](#مقارنة-البدائل-ومتى-لا-تستخدم-j-sigma)
- [نظرة عامة على البنية المعمارية](#نظرة-عامة-على-البنية-المعمارية)
- [اللهجات المدمجة والإضافات المخصصة](#اللهجات-المدمجة-والإضافات-المخصصة)
  - [توسيع مخطط OCSF عبر SigmaSchemaProfile](#توسيع-مخطط-ocsf-عبر-sigmaschemaprofile)
- [نتائج الاختبارات والتكافؤ المعتمدة](#نتائج-الاختبارات-والتكافؤ-المعتمدة)
  - [إفصاح صريح حول نطاق الحدث الواحد](#إفصاح-صريح-حول-نطاق-الحدث-الواحد)
- [الأدلة والوثائق التقنية](#الأدلة-والوثائق-التقنية)
- [منظومة J-Tech](#منظومة-j-tech)
- [الأمن والخصوصية وترخيص Apache-2.0](#الأمن-والخصوصية-وترخيص-apache-20)

---

> **إصدار `v1.0.0`:** حزمة **`@j-tech-sa/sigma`** (`Apache-2.0`) على [`https://github.com/J-Tech-sa/J-Sigma`](https://github.com/J-Tech-sa/J-Sigma) · **تتطلب Node.js `>= 22.18.0`** (تحميل كسول لوحدة `node:sqlite` مع `0 B` في `stderr` وصفر تحذيرات `ExperimentalWarning: SQLite` عند استيراد الحزمة، إضافةً إلى مسار `@j-tech-sa/sigma/compiler` النقي الخالي من `node:*` لبيئات Edge والمتصفحات وQuickJS) · اعتماديتا تشغيل فقط `yaml@2.9.1` (`ISC`) و`zod@^4.0.0` (`MIT`) مع `@duckdb/node-api@2.0.1-r.1` (`MIT`) الاختيارية · **`265` اختباراً ناجحاً عبر `10` ملفات اختبار (`0` إخفاقات، `0.0 B` خروج شبكي)** · `5` مسارات تصدير فرعية (`56` رمزاً في `SIGMA_ERROR_CODES`) · `7` أوامر متدفقة في أداة `j-sigma` (`dialects` و`validate` و`compile` و`explain` و`eval` و`parity-check` و`demo`)

## البدء السريع وتجربة 10 ثوانٍ

### التثبيت السريع عبر npm وpnpm وnpx

ثبّت حزمة `@j-tech-sa/sigma` مباشرة من `npm` أو شغّل أداة `j-sigma` فوراً عبر `npx` دون تشغيل نصوص التثبيت:

<div dir="ltr">

```bash
# 1. التثبيت عبر npm أو pnpm
npm install --ignore-scripts @j-tech-sa/sigma
pnpm add --ignore-scripts @j-tech-sa/sigma

# 2. تشغيل العرض التجريبي غير المتصل لـ 6 لهجات عبر npx
npx --yes --ignore-scripts --package @j-tech-sa/sigma j-sigma demo --json

# 3. تثبيت SQLite فقط دون @duckdb/node-api (يوفّر ~48.00% من ذروة RSS)
npm install --omit=optional --ignore-scripts @j-tech-sa/sigma
pnpm add --no-optional --ignore-scripts @j-tech-sa/sigma
```

</div>

### البناء والتشغيل من الشيفرة المصدرية

استنسخ المستودع [`https://github.com/J-Tech-sa/J-Sigma`](https://github.com/J-Tech-sa/J-Sigma)، وثبّت الاعتماديات المقفلة محلياً دون تشغيل نصوص التثبيت، ثم ابنِ الحزمة وشغّل `dist/src/core/cli-bin.js` محلياً دون أي اتصال شبكي أو ثنائيات خارجية:

<div dir="ltr">

```bash
git clone https://github.com/J-Tech-sa/J-Sigma.git
cd J-Sigma
pnpm install --frozen-lockfile --ignore-scripts
pnpm build

# 1. عرض اللهجات المدمجة الست وإضافات الترجمة
node dist/src/core/cli-bin.js dialects --json

# 2. تصريف قاعدة Sigma YAML إلى لغة Splunk SPL (splunk_spl) عبر الإدخال القياسي
printf '%s\n' \
  'title: Whoami Process Execution' \
  'id: demo-whoami-001' \
  'logsource:' \
  '  product: windows' \
  '  category: process_creation' \
  'detection:' \
  '  selection:' \
  '    Image|endswith: "\\whoami.exe"' \
  '  condition: selection' \
  | node dist/src/core/cli-bin.js compile --dialect splunk_spl --stdin --json

# 3. تشغيل العرض التجريبي المدمج للغات الست والتكافؤ المحلي
node dist/src/core/cli-bin.js demo --json
```

</div>

تدعم أداة `j-sigma` `7` أوامر فرعية: `dialects` و`validate` و`compile` و`explain` و`eval` و`parity-check` و`demo`. وفي البيئات المقيدة التي لا تحتاج محرك DuckDB التحليلي، ثبّت المصدر عبر `pnpm install --frozen-lockfile --no-optional --ignore-scripts` (حيث يفشل استدعاء DuckDB بأمان عبر `ERR_SIGMA_DUCKDB_UNAVAILABLE`).

### مثال TypeScript SDK وملفات OCSF

تتوفر أمثلة تنفيذية جاهزة للاستخدام دون اتصال في [`examples/ts-sdk-quickstart.ts`](examples/ts-sdk-quickstart.ts) و[`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) (تغطي المسارات الفرعية الـ `5` بما فيها `@j-tech-sa/sigma/compiler` الخالي من `node:*` و`compileSigma()` و`createSqlDialectHooks()` و`buildCreateIndexesSql()` و`SqliteSigmaEngine.pruneRollingWindow()`):

<div dir="ltr">

```typescript
import {
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  createDefaultSchemaRegistry,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  SqliteSigmaEngine,
  splunkSplDialectPlugin,
  type SigmaSchemaProfile,
} from '@j-tech-sa/sigma';
import { compileSigma } from '@j-tech-sa/sigma/compiler';

const sigmaYaml = `
title: LSASS Process Access Detection
id: demo-lsass-access-001
logsource:
  product: windows
  category: process_access
detection:
  sel:
    SourceImage|endswith: '\\procdump.exe'
    TargetImage|endswith: '\\lsass.exe'
  condition: sel
`;

// 1. مخطط OCSF الموسّع يفصل SourceImage (source_image) عن TargetImage (target_image)
const profile: SigmaSchemaProfile = DEFAULT_OCSF_EXTENDED_PROFILE;
const registry = createDefaultSchemaRegistry();

// 2. تصريف القاعدة إلى SQLite SQL (أو عبر الواجهة الموحدة compileSigma لأي من اللهجات الست)
const compiledSql = compileSigmaRule(sigmaYaml, {
  targetDialect: 'sqlite',
  schemaRegistry: registry,
});
const unifiedKql = compileSigma(sigmaYaml, { targetDialect: 'sentinel_kql', schemaRegistry: registry });

const engine = new SqliteSigmaEngine({ allowInMemory: true, dbPath: ':memory:', schemaProfile: profile });
engine.loadEvents([
  {
    event_uid: 'ev-10-synthetic',
    class_uid: 1007,
    logsource_product: 'windows',
    logsource_category: 'process_access',
    source_image: 'C:\\Tools\\procdump.exe',
    target_image: 'C:\\Windows\\System32\\lsass.exe',
  },
]);
const evalResult = engine.evaluateRule(compiledSql);
engine.pruneRollingWindow({ maxRows: 10_000 });
engine.close();

// 3. ترجمة القاعدة نفسها إلى Splunk SPL عبر إضافة splunk_spl المدمجة
const splResult = compileSigmaRuleWithPlugin(sigmaYaml, splunkSplDialectPlugin, {
  schemaRegistry: registry,
  indexName: 'windows_ocsf',
});

console.log({
  matchedCount: evalResult.matchedCount,
  splunkQuery: splResult.query,
  kqlValid: unifiedKql.valid,
});
```

</div>

---

## موجهات جاهزة للوكلاء الذكيين

يمكنك نسخ أيٍّ من الموجهات التالية ولصقه مباشرة في **Claude Code أو Cursor أو Antigravity أو Windsurf أو Codex أو Copilot أو `J-Agent`** مع الالتزام بضوابط [`AGENTS.md`](AGENTS.md) و[`SECURITY.md`](SECURITY.md).

### الموجّه 1 — تصريف قواعد Sigma والتحقق منها عبر اللهجات الست

> اقرأ [`AGENTS.md`](AGENTS.md) و[`SECURITY.md`](SECURITY.md) أولاً. صرّف قاعدة/قواعد Sigma YAML في `<path-or-inline>` وتحقق منها عبر جميع لهجات `@j-tech-sa/sigma` الست (`sqlite` و`duckdb` و`opensearch_dsl` و`splunk_spl` و`sentinel_kql` و`qradar_aql`) باستخدام ملف المخطط `ocsf-extended-v1` المكوّن من `79` عموداً و`254` مفتاح `unmapped_attrs` معتمداً (أو وسّعه عبر `SigmaSchemaRegistry.extend()` مع إبقاء `allowArbitraryUnmappedKeys: false`). نفّذ `node dist/src/core/cli-bin.js validate --strict-regex --json` و`node dist/src/core/cli-bin.js explain --json` واعرض أي أخطاء `ERR_SIGMA_*` دون إرخاء قيود ReDoS أو فحص المعرّفات.

### الموجّه 2 — التقييم المحلي غير المتصل والتحقق من التكافؤ

> اقرأ [`AGENTS.md`](AGENTS.md) و[`SECURITY.md`](SECURITY.md) أولاً. أنشئ نص تقييم وتحقق من التكافؤ غير متصل يستخدم `SqliteSigmaEngine` (مع `pruneRollingWindow()`) و`DuckDbSigmaEngine` الاختياري (`@j-tech-sa/sigma/duckdb`) و`InMemoryOpenSearchDslEngine` (بما في ذلك البث المباشر عبر `evaluateBatchStream()`) على أحداث OCSF اصطناعية `100%` متوافقة مع **المادة 29 من نظام حماية البيانات الشخصية السعودي (Saudi PDPL Article 29)** (دون أي أسماء مضيفين حقيقية أو بيانات شخصية أو أسرار). أبقِ `allowArbitraryUnmappedKeys: false` كإعداد افتراضي صارم، وتحقق من صفر خروج شبكي (`0.0 B`) تحت حارس `scripts/wan-egress-guard.mjs` (`ERR_WAN_EGRESS_NONZERO`) مع تطابق `matchedEventUids` عبر `node dist/src/core/cli-bin.js parity-check --json`.

### الموجّه 3 — تطوير إضافة لهجة SIEM مخصصة

> اقرأ [`AGENTS.md`](AGENTS.md) و[`SECURITY.md`](SECURITY.md) أولاً وراجع [`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts). نفّذ إضافة لهجة SIEM مخصصة بلغة `TypeScript` عبر `defineSigmaDialectPlugin()` و`createSqlDialectHooks()` و`compileRuleToDialectQuery()` و`compileSigmaRuleWithPlugin()` من `@j-tech-sa/sigma/dialects` (أو `@j-tech-sa/sigma/compiler` لبيئات Edge) وتحقق من تصريفها عبر `compileSigma()`. افحص كل اسم جدول وفهرس وعمود عبر `assertSafeSqlIdentifier()`، وأصدِر معاملات ربط موضعية بدلاً من دمج القيم نصياً، وارمِ أخطاء `SigmaError` منظمة عند الميزات غير المدعومة، ثم أضف اختبارات تحت `node:test` تعمل مع `scripts/wan-egress-guard.mjs`.

---

## لماذا J-Sigma

تضطر فرق الأمن السيبراني غالباً لتشغيل مسارات Python منفصلة أو الحفاظ على مترجمات مكررة، مما يرفع التعقيد ومخاطر التراخيص أو حقن الاستعلامات. يقدّم **`J-Sigma`** بديلاً خفيفاً وموثوقاً بالكامل بلغة `TypeScript` ESM:

| ما الذي يتعطل بدون J-Sigma | ما الذي يقدمه J-Sigma | المقياس المعتمد |
| :--- | :--- | :--- |
| **مسارات Python الفرعية وتشابك التراخيص المقيدة** تفرض تعقيد الربط بين البيئات أو مخاطر `LGPL`/`GPL`/`RPL` داخل أدوات TypeScript/Node.js | **مكتبة TypeScript ESM وأداة CLI نقية بترخيص `Apache-2.0`:** دون عمليات فرعية، وبصفر اعتماديات مقيدة (`yaml@2.9.1` `ISC` و`zod@^4.0.0` `MIT` و`@duckdb/node-api@2.0.1-r.1` `MIT` اختيارياً) وبكلفة API `$0.00` مع مسار `@j-tech-sa/sigma/compiler` الخالي من `node:*` | **`0` اعتماديات مقيدة** (`0.0 B` خروج شبكي، `$0.00` كلفة API) · إقلاع بارد **`89.42 ms` `p50`** (`c0-7`، `0 B` في `stderr`) |
| **دمج القيم نصياً وإهمال تهريب البدل** يفتحان ثغرات حقن أو يفسدان محارف `%` و`_` و`\` أو يعتمدان على نصوص Painless | **تصريف آمن ومقيّد بالمعاملات عبر `6` لهجات:** معاملات `?` في `sqlite`/`duckdb`، وJSON خالٍ من Painless في `opensearch_dsl`، وتمرير `\` الحرفي بمستوى واحد داخل `like()` مع البديل `match()` عند ورود `%` أو `_` حرفياً (`splunk_spl`)، والواجهة الموحدة `compileSigma()` و`createSqlDialectHooks()` وفحص المعرّفات | **`6` لهجات** بسرعة **`9,168.18`–`10,105.09` تصريف/ث** (`c0-7` `p50`، دفعة `300` قاعدة دون إخفاق) · **`0`** نصوص Painless |
| **أنماط ReDoS وقنابل YAML ومفاتيح `__proto__`** تعلّق محركات التقييم أو تلوّث الكائنات عند معالجة قواعد غير موثوقة | **حراس فشل صريح لـ ReDoS والبايت كود وAST وYAML:** محرك أمان موحّد (Thompson NFA / Lazy-DFA كثيف ومتناثر بسعة `512 KiB` / `Shift-And` غير كسول؛ الطول `1,000`، العمق `16`، المجموعات اللاقطة `16` في `sigma` و`32` في `runtime`، التكرار المحدود الفردي والمتداخل `256`، المدى التراكمي `320`، سقف `512` ذرة موسّعة موحّد بين `'sigma'` و`'runtime'` مع استثناء `Shift-And` غير الكسول، حارس Sipser `12`، رفض صريح لرايات `/u`/`/v` المفحوصة عبر V8 وهروب `\p{...}`/`\pL` في `'sigma'`، ميزانية `16,384`، وحدود بايت كود Pike VM على AST المدمج `MAX_CAPTURE_WORK_BUDGET = 2_600` / `MIN_CAPTURE_GUARD = 0` / `CAPTURE_WORK_BASE_WEIGHT = 4` / `MAX_CAPTURE_EFFECTIVE_SPAN = 328` / `MAX_RUNTIME_DFS_OPS = 80` / `MAX_PIKE_PROGRAM_INSTS = 1_200` / `MAX_PIKE_SPLIT_JMP_OPS = 400` / `MAX_DEAD_TRACE_ENTRIES = 32_768` مع تحجيم `O(N)` محمي بالحد الأدنى وزمن `100 KB <= 50 ms` للتقييم البوليني), عمق الشروط (`64`)، الأسماء المستعارة (`50`)، وحظر `__proto__`/`constructor`/`prototype` | رفض **`100%` (`7/7` أنماط ReDoS)** عند **`0.1735 ms` `p99`** · حارس `50x` `*` (`0` مطابقة عبر `10k` حرف) |
| **تداخل الحقول في مخططات `29` عموداً** يخلط `SourceImage` بـ `TargetImage` أو يسمح بأسماء أعمدة عشوائية داخل SQL | **سجل `ocsf-extended-v1` غير المتصادم والقابل للتوسيع:** فصل `source_image` و`target_image` ضمن **`79` عموداً معرّف النوع و`254` مفتاح `unmapped_attrs` معتمداً** (`allowArbitraryUnmappedKeys: false`) مع فهارس `buildCreateIndexesSql()` الاختيارية ودعم `ocsf-legacy-29` | **`79` عموداً** + **`254` مفتاحاً معتمداً** · رفض فوري `ERR_SIGMA_UNMAPPED_FIELD` للحقول غير المصرّح بها |
| **التقييم السحابي يعرّض السجلات لمخاطر المادة 29 من نظام حماية البيانات الشخصية** مع تحذيرات `SQLite` وحزم أصلية ثقيلة | **محركات محلية كسولة بصفر خروج شبكي:** تحميل كسول لـ `node:sqlite` (`0 B` في `stderr`) مع `pruneRollingWindow()`، وبث NDJSON مقطّع بسقف `MAX_NDJSON_LINE_CHARS = 4 MiB` (`ERR_CLI_IO`)، و`DuckDbSigmaEngine` الاختياري (`256MB` و`enable_external_access = false` و`close()` متكرر آمن)، والبث المباشر عبر `InMemoryOpenSearchDslEngine.evaluateBatchStream()`، وحارس `12` سطحاً شبكياً | حظر **`12 / 12`** سطحاً شبكياً (`ERR_WAN_EGRESS_NONZERO`) · وضع **`--omit=optional`** يوفّر **`48.00%` من ذروة RSS** (`155.43 -> 80.82 MiB`) · **`265 / 265`** اختباراً ناجحاً |
| **إسقاط القواعد بصمت وتفاوت محركات SQL/DSL** يحدثان ثغرات غير مرصودة بين الاختبار المحلي ومنصات SIEM | **تغطية `SigmaHQ` موثقة وتكافؤ حتمي:** تشخيص صريح `ERR_SIGMA_*` عبر `6` لهجات وتطابق SHA-256 متعدد الأحجام بين `sqlite` و`duckdb` | **`99.72%`** (`3,154 / 3,163` عبر `5` لهجات) · **`99.56%`** (`opensearch_dsl`) · **تطابق `100%` (`6 / 6`) عبر SHA-256** (حتى **`724,990.19 ev/s`** في DuckDB) |

### مقارنة البدائل ومتى لا تستخدم J-Sigma

| الأداة / المكتبة | الترخيص | اللغة / نمط التسليم | نقطة القوة الأساسية والمفاضلة المعمارية |
| :--- | :---: | :--- | :--- |
| **`@j-tech-sa/sigma` (`J-Sigma`)** | `Apache-2.0` | مكتبة TypeScript ESM وأداة `j-sigma` (`Node.js >= 22.18.0`) | مصرّف قواعد حدث واحد إلى OCSF (`6` لهجات وواجهة إضافات SPI) مع حراس ReDoS/Prototype/WAN وتكافؤ SQLite/DuckDB/OpenSearch محلي؛ يستبعد قواعد الارتباط من النواة |
| **`SigmaHQ/pySigma`** | `LGPL-2.1` | مكتبة Python ومنظومة إضافات | منظومة Sigma مجتمعية واسعة وتغطية متعددة لمنصات SIEM ودعم للارتباط عبر الإضافات؛ يتطلب بيئة Python والالتزام بضوابط ترخيص `LGPL-2.1` |
| **`jopohl/sigma-rust`** و**`timescale/rsigma`** | `MIT OR Apache-2.0` (`sigma-rust`)، `MIT` (`rsigma`) | مكتبتا Rust | تحليل ومطابقة قواعد Sigma بلغة Rust داخل الخدمات الثنائية الأصلية؛ لا توفران حزمة Node.js ESM لإخراج OCSF SQL/DSL/SIEM |
| **`WithSecureLabs/chainsaw`** | `GPL-3.0` | أداة سطر أوامر Rust | أداة فحص جنائي رقمي مباشرة لملفات `.evtx` وMFT؛ أداة CLI بترخيص `GPL-3.0` وليست مكتبة تصريف Node.js بترخيص `Apache-2.0` |
| **`Yamato-Security/hayabusa`** | `RPL-1.5` + قواعد `DRL-1.1` | أداة سطر أوامر Rust | مولّد خط زمني سريع لسجلات Windows `.evtx` مع قواعد مدمجة؛ يخضع لتراخيص `RPL-1.5` / `DRL-1.1` وليس حزمة SDK نقية بترخيص `Apache-2.0` |
| **`bradleyjkemp/sigma-go`** و**`markuskont/go-sigma-rule-engine`** | `MIT` (`sigma-go`)، `Apache-2.0` (`go-sigma-rule-engine`) | مكتبتا Go | تحليل ومطابقة قواعد Sigma داخل مسارات القياس المكتوبة بلغة Go بدلاً من مسارات TypeScript/Node.js لـ SQLite/DuckDB/OpenSearch |

لا يتم اختلاق أي أرقام إنتاجية أو كمون غير مقاسة للأدوات النظيرة؛ راجع [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) للمقارنة المعمارية الكاملة والقياسات المختومة لـ `J-Sigma`.

**متى لا تستخدم `J-Sigma`:**

- **الارتباط الزمني متعدد الأحداث الجاهز مباشرة:** تقبل النواة قواعد الحدث الواحد فقط وترفض كتل `correlation:` بشكل صريح (`ERR_SIGMA_CORRELATION_RULE`)؛ استخدم مشغّل ارتباط لاحقاً خارج النواة أو محركاً مخصصاً إذا كنت تحتاج نوافذ ربط حالة جاهزة.
- **فحص ملفات التحقيق الجنائي `.evtx` أو NTFS MFT الخام:** يقيّم `J-Sigma` أحداث OCSF بصيغة JSON/NDJSON المطبّعة ولا يحلل ثنائيات `.evtx` أو MFT مباشرة (استخدم `WithSecureLabs/chainsaw` أو `Yamato-Security/hayabusa` للفرز الجنائي المباشر).
- **بيئات Python المعتمدة كلياً على إضافات `pySigma`:** إذا كان مسارك يعمل بالكامل في Python ويعتمد على إضافات `pySigma` المجتمعية المخصصة، فالأفضل البقاء على `SigmaHQ/pySigma` بدلاً من إضافة جسر Node.js.
- **محركات التخزين المحلية SQLite / DuckDB وأداة CLI خارج Node.js `>= 22.18.0`:** يعمل التحليل النحوي ومخطط OCSF وحماية ReDoS والتصريف عبر اللهجات الست ومقيّم `InMemoryOpenSearchDslEngine` في بيئات Edge والمتصفحات وQuickJS عبر المسار `@j-tech-sa/sigma/compiler` الخالي من `node:*` و`Buffer` و`process`، بينما تتطلب محركات التخزين `SqliteSigmaEngine` و`DuckDbSigmaEngine` وبث ملفات NDJSON وأداة `j-sigma` بيئة Node.js `>= 22.18.0`.

---

## نظرة عامة على البنية المعمارية

<div dir="ltr">

```mermaid
flowchart LR
    YAML["Sigma YAML Rule"] --> Guard["YAML Prototype & Strict Zod Guard"]
    Guard --> Cond["Condition AST + 23 Modifiers + Single-Source ReDoS Engine"]
    Cond --> Schema["SigmaSchemaRegistry (79-col / 254-key ocsf-extended-v1 / Custom)"]
    Schema --> CoreComp["Core Compiler + compileSigma() (@j-tech-sa/sigma/compiler)"]
    Schema --> PluginSPI["Dialect Plugin SPI (defineSigmaDialectPlugin / createSqlDialectHooks)"]
    CoreComp --> Sqlite["SqliteSigmaEngine (lazy node:sqlite WAL + pruneRollingWindow)"]
    CoreComp --> Duckdb["DuckDbSigmaEngine (Optional @duckdb/node-api)"]
    CoreComp --> OSDsl["InMemoryOpenSearchDslEngine (Scriptless Query DSL + Streaming)"]
    PluginSPI --> Builtins["Built-Ins: splunk_spl / sentinel_kql / qradar_aql / Custom"]
```

</div>

راجع [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) للاطلاع على تفاصيل مراحل التصريف وتحليل الشروط وتطبيع حقول `logsource`.

---

## اللهجات المدمجة والإضافات المخصصة

| معرّف اللهجة | المسار البرمجي | شكل المخرجات | ضوابط الأمان والتهريب |
| :--- | :--- | :--- | :--- |
| `sqlite` | النواة (`compileSigmaRule`) | SQL مميّز بمعاملات `?` | تحميل كسول لوحدة `node:sqlite` مع دالة `regexp()` حتمية وذاكرة تخزين محدودة |
| `duckdb` | النواة (`compileSigmaRule`) | SQL مميّز بمعاملات `?` | فحص توافق RE2 وحد ذاكرة `256MB` افتراضياً مع `enable_external_access = false` |
| `opensearch_dsl` | النواة (`compileSigmaRule`) | Query DSL JSON مميّز بالمعاملات | صفر نصوص Painless وحارس Lucene (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`) |
| `splunk_spl` | إضافة (`@j-tech-sa/sigma/dialects`) | لغة استعلامات Splunk SPL | تهريب قيم SPL الحرفية (`params` للبيانات الوصفية فقط)؛ تمرير `\` الحرفي بمستوى واحد داخل `like()` مع البديل `match()` عند ورود `%`/`_` حرفياً |
| `sentinel_kql` | إضافة (`@j-tech-sa/sigma/dialects`) | لغة استعلامات Microsoft Sentinel KQL | التحقق الصارم من أسماء الجداول والأعمدة |
| `qradar_aql` | إضافة (`@j-tech-sa/sigma/dialects`) | لغة استعلامات IBM QRadar AQL | تهريب شروط `ILIKE`/`MATCHES` فوق حقول OCSF |

يمكنك بناء مترجم خاص لأي منصة SIEM/EDR عبر `defineSigmaDialectPlugin()` و`createSqlDialectHooks()` و`compileRuleToDialectQuery()` و`compileSigmaRuleWithPlugin()` (أو عبر الواجهة الموحدة `compileSigma()`) — راجع [`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) و[مصفوفة توافق مواصفات Sigma ودليل الترحيل](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#sigma-specification-compatibility-matrix).

### توسيع مخطط OCSF عبر SigmaSchemaProfile

يدير `SigmaSchemaRegistry` ملف المخطط `SigmaSchemaProfile` (`DEFAULT_OCSF_EXTENDED_PROFILE` بـ `79` عموداً معرّف النوع و`254` مفتاح `unmapped_attrs` معتمداً، أو `LEGACY_29COL_OCSF_PROFILE` بـ `29` عموداً). استخدم `registry.extend(...)` لإضافة أعمدة أو مفاتيح `unmapped_attrs` معتمدة دون تعديل نواة المكتبة:

<div dir="ltr">

```typescript
import { createDefaultSchemaRegistry } from '@j-tech-sa/sigma';

const customRegistry = createDefaultSchemaRegistry().extend({
  id: 'org-extended-v1',
  extraColumns: [{ name: 'cloud_account_id', type: 'string' }],
  fieldMappings: {
    CloudAccountId: 'cloud_account_id',
    TenantTag: 'unmapped.TenantTag',
  },
  unmappedFields: ['CustomVendorField'],
});
```

</div>

ترفض النواة أي مفاتيح غير معروفة بالخطأ `ERR_SIGMA_UNMAPPED_FIELD` بشكل صارم ما لم تُعرَّف صراحةً ضمن ملف `SigmaSchemaProfile` النشط أو يُفعَّل خيار `allowArbitraryUnmappedKeys: true`.

---

## نتائج الاختبارات والتكافؤ المعتمدة

تُحفظ جميع إيصالات Schema `2.0.0` المختومة في [`benchmarks/results/SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt)، وقد نُفّذت محلياً دون أي اتصال شبكي (`0.0 B` خروج شبكي، `0.0 MiB` من ذاكرة GPU، وتكلفة سحابية `$0.00`) على جهاز **`HP ZBook Fury G1i 16`** (`Intel Core Ultra 9 285HX` و`128 GiB DDR5`) مع التثبيت على النوى عبر `taskset -c 0` (`c0`) و`taskset -c 0-7` (`c0-7`)، مقارنةً بسقف بيئة الطرفيات لدى العملاء (`<= 512 MiB` لذروة RSS وحد ذاكرة `256MB` لـ DuckDB):

| الحزمة والإيصال | النطاق | النتيجة المختومة المعتمدة |
| :--- | :--- | :--- |
| **الحزمة 1 — الإقلاع البارد وتصريف 6 لهجات** ([`suite1-shootout-c0-7.json`](benchmarks/results/suite1-shootout-c0-7.json)، [`suite1-shootout-c0.json`](benchmarks/results/suite1-shootout-c0.json)) | عمليات معزولة (`cli-bin.js --version`، استيراد ESM لـ 6 لهجات، تهيئة المحركات، تصريف `300` قاعدة) | `--version`: **`89.42 ms` `p50`** (`78.84 MiB`، `0 B` في `stderr` على `c0-7`؛ `105.48 ms` على `c0`) · استيراد ESM + أول تصريف لـ 6 لهجات: **`101.65 ms` `p50`** (`79.49 MiB`) · تهيئة `SqliteSigmaEngine` **`90.78 ms` `p50`** (`80.24 MiB`) مقابل `DuckDbSigmaEngine` **`107.57 ms` `p50`** (`136.41 MiB`) · إنتاجية `300` قاعدة (`c0-7` `p50`): **`9,168.18`–`10,105.09` تصريف/ث** عبر جميع اللهجات الست (`9,754.19` مجتمعةً) |
| **الحزمة 2 — تغطية BYO `SigmaHQ` متعددة اللهجات** ([`suite2-sigmahq-coverage.json`](benchmarks/results/suite2-sigmahq-coverage.json)) | `3,163` قاعدة حدث واحد (`SigmaHQ @ 97a340da810a1dc0a0f937caf462c912a9923528`، `2,426` Windows و`737` غير Windows) | **`3,154 / 3,163` (`99.72%`)** عبر `5` لهجات (`sqlite`، `duckdb`، `splunk_spl`، `sentinel_kql`، `qradar_aql`؛ **`4,338.18`–`4,419.46` قاعدة/ث** `p50`) · **`3,149 / 3,163` (`99.56%`)** في `opensearch_dsl` (**`4,087.35` قاعدة/ث** `p50`، ذروة RSS **`284.31 MiB`**) · قواعد Windows: **`99.71%`** (`2,419/2,426`) و`opensearch_dsl` **`99.55%`** (`2,415/2,426`) · غير Windows: **`99.73%`** (`735/737`) و`opensearch_dsl` **`99.59%`** (`734/737`) |
| **الحزمة 3 — التوسّع المعزول والتكافؤ** ([`suite3-scale-c0-7.json`](benchmarks/results/suite3-scale-c0-7.json)، [`suite3-scale-c0.json`](benchmarks/results/suite3-scale-c0.json)) | انتقائية معايرة `0.5%–5.0%` (`1k`–`100k × 100`، `10k × 1,500`، `100k × 1,500` بحد `memoryLimit: '256MB'`) | **تطابق SHA-256 بنسبة `100%` لمجموعة النتائج (`6 / 6` نقاط)** على `c0` و`c0-7` · `100k × 100` (`c0-7`): SQLite **`114,408.90 ev/s`** (`874.06 ms` `p50`، `399.73 MiB`) مقابل DuckDB **`724,990.19 ev/s`** (`137.93 ms` `p50`، `511.01 MiB`) بتسارع **`6.337x`** (نقطة التفوق عند `5,000 × 100` في `c0-7` و`20,000 × 100` في `c0` حيث يبلغ **`3.168x`** عند `100k`) · `10k × 1,500` (`c0-7`): SQLite **`8,814.72 ev/s`** مقابل DuckDB **`27,998.81 ev/s`** (**`3.176x`**) · `100k × 1,500` في DuckDB (حد `256MB`): `c0` **`18,321.68 ev/s`** (`682.45 MiB`) -> `c0-7` **`35,716.85 ev/s`** (`2,799.80 ms` `p50`، `828.58 MiB`) |
| **الحزمة 4 — الاختبار العدائي وحجم التثبيت المصغّر** ([`suite4-adversarial-portability.json`](benchmarks/results/suite4-adversarial-portability.json)) | إجهاد ReDoS (`7` أنماط، `5,800` عملية/دفعة)، فحص `12` سطحاً شبكياً، ومقارنة `--omit=optional` | رفض `100%` من أنماط ReDoS (`ERR_SIGMA_REGEX_REDOS_REJECTED`) بزمن **`0.1735 ms` `p99`** للاستدعاء المفرد (`1.3897 ms` كحد أقصى) · حظر **`12 / 12`** من أسطح الشبكة (`ERR_WAN_EGRESS_NONZERO`، `0 B` خروج شبكي) · التثبيت بوضع SQLite فقط `--omit=optional` يوفّر **`48.00%` من ذروة RSS** (`155.43 -> 80.82 MiB`) ويخفض الإقلاع البارد (`162.12 -> 95.59 ms` `p50`) |

راجع [`benchmarks/README.md`](benchmarks/README.md) و[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) و[`benchmarks/results/SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt) لتفاصيل المنهجية والإحصاءات (`p50`/`p95`/`p99`/`cvPct`) وأمر التحقق `pnpm bench:verify`.

### إفصاح صريح حول نطاق الحدث الواحد

للحفاظ على بساطة `J-Sigma` ونقائه بترخيص `Apache-2.0`:

- **قواعد الحدث الواحد فقط وواجهة التمديد الخارجية المحايدة:** ترفض النواة ملفات YAML متعددة المستندات (`ERR_SIGMA_MULTI_DOC`) وكتل الارتباط الزمني `correlation:` (`ERR_SIGMA_CORRELATION_RULE`) بشكل صريح؛ ولتمكين المستدعين من ربط مقيمي الارتباط الزمني الخارجيين دون تعديل النواة، تحافظ ملفات `compiler.ts` و`opensearch-dsl.ts` و`sqlite-engine.ts` و`duckdb-engine.ts` على حقول التمرير الاختيارية المحايدة (`isCorrelation` و`correlationPlan` و`evaluateCorrelationInMemory` و`correlationEvaluator` و`correlationRowsByRuleId`) مع بقاء `isCorrelation: false` دائماً في تصريف النواة.
- **إدخال أحداث OCSF المطبّعة بصيغة JSON/NDJSON فقط:** تستهلك محركات التقييم المحلية (`SqliteSigmaEngine` و`DuckDbSigmaEngine` و`InMemoryOpenSearchDslEngine`) وأوامر `j-sigma eval` و`parity-check` سجلات OCSF مطبّعة بصيغة JSON/NDJSON فقط، ولا يقوم `J-Sigma` بتحليل ملفات `.evtx` أو ثنائيات NTFS MFT الخام.
- **استهداف أعمدة OCSF في إضافات SIEM المدمجة:** تصدر الإضافات المدمجة `splunk_spl` و`sentinel_kql` و`qradar_aql` استعلامات تستهدف أسماء أعمدة OCSF المطبّعة (مثل `process_name` و`command_line` و`source_image` و`target_image` و`dst_port`) ما لم يتم تخصيصها عبر `SigmaSchemaRegistry.extend()`.
- **نطاق التشغيل (`Node.js >= 22.18.0` مقابل `@j-tech-sa/sigma/compiler`):** يعمل التحليل النحوي وتخطيط OCSF والتصريف عبر اللهجات الست ودالة `evaluateOpenSearchDslOnEvent` بدون `node:*` أو `Buffer` أو `process` عبر المسار الفرعي `@j-tech-sa/sigma/compiler` (المناسب لبيئات Edge والمتصفحات وQuickJS)، بينما تستهدف محركات التخزين المحلية (`SqliteSigmaEngine` و`DuckDbSigmaEngine`) وبث ملفات NDJSON وأداة `j-sigma` بيئة Node.js `>= 22.18.0`.
- **معايرة الإنذارات الكاذبة خارج النواة:** تتطلب حزم قواعد Sigma المجتمعية الخام معايرةً وتصفيةً للإنذارات الكاذبة في الطبقات اللاحقة خارج `@j-tech-sa/sigma` قبل تفعيل التنبيهات الإنتاجية.
- **نموذج تنفيذ OpenSearch:** يُخرج هدف `opensearch_dsl` كائن Query DSL JSON آمناً وخالياً من نصوص Painless لتشغيله على عقد OpenSearch الإنتاجية، بينما يقتصر `InMemoryOpenSearchDslEngine` على الاختبار المحلي والتحقق من التكافؤ.
- **حدود `\b` و`\B` في التعبيرات النمطية:** تعمل محركات SQLite وDuckDB (RE2) مع حدود الكلمات `\b`/`\B`، بينما يرفضها مترجم Lucene الخاص بـ OpenSearch بالخطأ `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`.
- **أداة مقارنة اختيارية غير مدمجة:** يتوفر نص مقارنة اختياري خارجي في [`benchmarks/comparators/pysigma-comparator.py`](benchmarks/comparators/pysigma-comparator.py) (`LGPL-2.1`) للاستخدام غير المتصل دون أن يُدمج أو يُستورد في `@j-tech-sa/sigma`؛ وتخطّاه الحزم المختومة الافتراضية تلقائياً (`status: "skipped_not_requested"`).

---

## الأدلة والوثائق التقنية

| الدليل / المورد | الوصف |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | مراحل التصريف، شجرة الشروط، سجل مخطط OCSF، وخفض SQL/DSL |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | التثبيت دون اتصال (`--ignore-scripts` و`pnpm --no-optional` / `npm --omit=optional`) وإعداد SQLite/DuckDB وأداة `j-sigma` |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) و[`benchmarks/README.md`](benchmarks/README.md) | منهجية الحزم الأربع المختومة Schema `2.0.0`، ملفات [`SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt)، وتشغيل BYO `SigmaHQ` |
| [`docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md`](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md) | تطوير إضافات `defineSigmaDialectPlugin()` / `createSqlDialectHooks()` وتوسيع OCSF و[دليل الترحيل إلى منصات SIEM](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#siem-migration-and-field-remapping-cookbook) و[مصفوفة توافق مواصفات Sigma](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#sigma-specification-compatibility-matrix) ومعالجة رموز `SIGMA_ERROR_CODES` الـ `56` |
| [`examples/ts-sdk-quickstart.ts`](examples/ts-sdk-quickstart.ts) و[`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) | أمثلة TypeScript SDK الجاهزة للتشغيل وإضافة لهجة SIEM مخصصة (`pnpm examples:verify`) |
| [`AGENTS.md`](AGENTS.md) و[`CONTRIBUTING.md`](CONTRIBUTING.md) | خريطة الوحدات، تسلسل التحقق من `10` خطوات، القواعد الهندسية، و[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |

---

## منظومة J-Tech

طُوّرت المنظومة وتُدار من الرياض، المملكة العربية السعودية تحت علامة **`J-Tech`** ([starify.thej.sa](https://starify.thej.sa/)). العلامات المحمية الشقيقة بموجب [`TRADEMARKS.md`](TRADEMARKS.md) هي **`J-Tech`** و**`J-Sigma`** و**`J-TaaC`** و**`J-Decision`** و**`J-Airlock`** و**`J-Agent`** و**`J-Star`** و**`J-Cyber`**:

| المشروع | الدور | الترخيص |
| :--- | :--- | :---: |
| [**`J-TaaC`**](https://github.com/J-Tech-sa/J-TaaC) (`@j-tech-sa/taac*`) | بروتوكول التشغيل السيادي (`definePort()` / `defineTool()`) وبوابات الصلاحيات والتنفيذ القابل للتراجع | `Apache-2.0` |
| [**`J-Decision`**](https://github.com/J-Tech-sa/J-Decision) (`@j-tech-sa/decision*`) | طبقة التحكم المعايرة للقرارات وحماية الانحراف OOD وبوابات الامتثال العربية والإنجليزية | `Apache-2.0` |
| **`J-Sigma`** (`@j-tech-sa/sigma`) | مصرّف قواعد Sigma السيادي إلى OCSF ومترجم اللهجات الست ومحرك التقييم المحلي | `Apache-2.0` |
| [**`J-Airlock`**](https://github.com/J-Tech-sa/J-Airlock) (`@j-tech-sa/airlock*`) | بوابة عمليات الذكاء الاصطناعي ثنائية الاتجاه، وكيل MCP/OpenAPI القابل للتراجع، وسلسلة `.jflight` | `Apache-2.0` |
| **منصة `J-Tech`** ([starify.thej.sa](https://starify.thej.sa/)) | عائلة الهندسة السيادية والأنظمة الدفاعية للمؤسسات (تشمل علامات `J-Agent` و`J-Star` و`J-Cyber` وفق [`TRADEMARKS.md`](TRADEMARKS.md)) | تجاري / سيادي |

---

## الأمن والخصوصية وترخيص Apache-2.0

- **صفر تتبع والالتزام بنظام حماية البيانات الشخصية (المادة 29):** لا يُجري `J-Sigma` أي اتصال خارجي (`0.0 B` خروج شبكي افتراضي)، وتفرض حزمة الاختبارات حارس الشبكة المحلي (`ERR_WAN_EGRESS_NONZERO` عبر `12` سطحاً شبكياً). استخدم دائماً عينات أحداث اصطناعية خالية من البيانات الشخصية التزاماً بمبادئ **المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL Article 29)**.
- **الإبلاغ الأمني والحوكمة:** أبلغ عن أي ثغرات محتملة بسرية عبر [`SECURITY.md`](SECURITY.md) (`security@j-tech.sa`، إشعار استلام خلال `48h` وفرز وتقييم أولي خلال `5` أيام عمل). راجع [`CONTRIBUTING.md`](CONTRIBUTING.md) و[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) و[`CHANGELOG.md`](CHANGELOG.md) قبل إرسال طلبات الدمج.
- **التراخيص والعلامات التجارية:** مرخص بموجب [رخصة Apache 2.0](LICENSE). راجع [`NOTICE`](NOTICE) لاعتماديات التشغيل (`yaml@2.9.1` `ISC`، `zod@^4.0.0` `MIT`، و`@duckdb/node-api@2.0.1-r.1` `MIT` اختيارياً) و[`TRADEMARKS.md`](TRADEMARKS.md) لسياسة العلامات التجارية.

</div>
