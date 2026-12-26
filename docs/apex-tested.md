<a id="english"></a>

# Tested on real Oracle APEX applications

**English** | [العربية](#arabic)

Kashif is measured on Oracle APEX applications that their owners published as source code. Every high or critical finding in
their APEX and PL/SQL code is read by hand. Three sets are used:

| Set | What it is | APEX pages |
|---|---|---:|
| Working set | 55 applications, APEX 18.1 to 26.2. Kashif is improved on these, so their numbers flatter it | 2,714 |
| First unseen set | 10 repositories, scanned after the 1.7.1 code was frozen; used for improvements since then | 533 |
| Second unseen set | 20 repositories, scanned after the 1.8.0 code was frozen: 10 SQL exports, 10 APEXlang | 1,769 |

## On applications Kashif had not seen

This is what a new user can expect. On the second unseen set, in the APEX and PL/SQL code:
**4 of 44 high and critical findings were false (9%)**. On the first unseen set, with 1.7.1, it was 5 of 31 (16%). Both
samples are small: one application more or less moves these percentages.

Seven of the 20 repositories have a high or critical finding in that code. Among the real ones are access tokens and passwords
written in the code, queries built from page items, and applications with no
authentication. Two of the seven come from one author and share a page with 9 of the 44 findings each.

**Outside APEX code the result is much worse.** The same repositories hold scripts and tools in Python, C# and TypeScript. One
of them is a developer tool in TypeScript with 126 high findings, most of them false in our reading. In the other scripts
10 of 19 were false. One repository also held a copy of a GitHub runner, whose C headers gave 1,674 false findings. The
instruction folders that AI assistants install (`.agents/`) were left out and not reviewed.

After the measurement we fixed the causes of the false findings in APEX code, and part of the others, before releasing 1.8.0. We
did not count again: on these 20 repositories a better number would no longer say anything about new code.

## What Kashif misses

Nobody has a list of every weakness in these applications, so we measure something narrower. `bench/apex_recall.py` takes
a protection the owners really wrote (a bind variable, an escaping call, `dbms_assert`), removes it, and checks whether Kashif
reports that place.

| Protection removed | Working set | Second unseen set |
|---|---:|---:|
| Bind variable replaced by concatenation | 91 of 91 | 10 of 10 |
| `dbms_assert` removed | 3 of 3 | none found |
| Escaping of a page item removed | 12 of 14 | 1 of 1 |
| `apex_escape` replaced by the raw value | 24 of 24 | 1 of 1 |
| Escaping of a value read from a table removed | 10 of 15 | 0 of 5 |

The last row is a real limit. A value from a table is reported only when the scanned code shows a user writing it: scan the
whole application with its packages, not one page. Some of these cases are also harmless (dates, fixed texts). The measurement says
nothing about kinds of weakness that no removed protection stands for, such as a missing authorization.

## On the working set

| | Kashif 1.7.0 | 1.7.1 | 1.8.0 | 1.8.1 |
|---|---:|---:|---:|---:|
| Applications scanned within ten minutes | 49 of 55 | 55 of 55 | 55 of 55 | 55 of 55 |
| High and critical findings | not complete | 224 | 224 | 221 |
| Of these, known to be false | | 11 | 6 | 6 |

Scanning again with the released 1.8.0, next to 1.8.1, gave 223, not 224. The only difference between the two is two duplicate
alerts that 1.8.1 no longer reports.

**Correction.** For 1.7.1 we published 9 false findings of 224. Reading them again, two more were false: requests to a fixed
server, reported as if a user chose the server. The right number is 11.

Four of the six that remain are one place reported from four pages: the unsafe branch needs a parameter that no page passes. The slowest
application took 69 seconds on four cores, with four scans running at once. Separate .js and .css files were left out.

## 1.8.1: outside APEX, and the values we do not report

**Other languages.** We tuned the rules on 77 public projects, then scanned 20 that had not been used. High and critical findings
went from 163 with 1.8.0 to 83. About two thirds of the 83 come from one project, and many of the rest are still false. We read those 83
and then fixed two more causes, so a new number needs new projects.

**Values read from a table.** Of 20 places where we removed the escaping, 10 are not reported. We read all ten: formatted dates,
counts, job names, and values that administrators maintain. We found no place where a visitor writes them, so the rule stays as it is.

## What changed in 1.8.0

- **APEXlang.** `.apx` files, new in APEX 26.1, are analysed like SQL exports.
- **Settings of modern exports.** Scanning the same applications in both formats showed that Kashif skipped the application
  settings of exports made since APEX 22, read one page protection code backwards, and did not read the named attributes of APEX 24.2.
- **An escaped argument no longer hides the raw one after it** in the same call.

## What changed in 1.7.1

- **Escaping inside a helper.** `return apex_escape.html(p);` now protects the caller too, for HTML only and not for SQL.
- **Types.** A number, a date, a boolean or a one-character flag carries no attack text.
- **File downloads.** What a routine writes after `owa_util.mime_header('text/csv')` is a file, not a page, so HTML in it
  is not script injection. It still is when the type is `text/html` or unknown.
- **Things that look like secrets.** Fingerprints in APEX 26 exports, pictures and fonts stored as text, file names,
  `.env.example`, and public keys.
- **Speed.** Some applications with a few megabytes of PL/SQL and JavaScript did not finish in several minutes.

Each fix has tests for the safe code and for its unsafe twin, which must still be reported.

## What this does not say

- It does not say that Kashif finds every weakness. No scanner does, and we do not know how many real problems in these
  applications it missed.
- The review was done by the Kashif project, not by an independent party, and only for high and critical findings.
- Published applications are often demos or small tools. Large in-house applications may look different.
- The list says which code was used, not which application has a finding. We publish totals only.

## Repeat the measurement

The repositories, with the exact commit of each, are in `bench/apex_corpus.tsv` of the source code:

```bash
python bench/apex_corpus.py ~/apex-corpus
```

It downloads the applications, scans them and prints the totals; `--holdout` and `--holdout-180` do the same for the unseen sets.
Then `python bench/apex_recall.py ~/apex-corpus` removes the protections. The counts of false positives come from the manual review.

## The applications

### Working set

| Repository | APEX version | Pages |
|---|---|---:|
| 600ner70/PTW_LV | 24.2, 26.1 | 46 |
| Aftorres02/OracleAPEX-ErrorShield | 26.1 | 28 |
| cxuOSU/osu-osfa-apex-application | 19.1 | 125 |
| denioflavio/apex-auth-lab-google-ords | 24.2 | 7 |
| Dunnnan/System-Biblioteczny | 24.1 | 45 |
| eliassidnawy/RMS | 23.2 | 10 |
| este6an13/oracle-apex-fixed-assets-app | 20.1 | 35 |
| flowsforapex/apex-flowsforapex | 22.1, 24.1 | 63 |
| giusepperainone/healthcare-project | 24.2 | 9 |
| goncalodoliveira/Sports-Betting-DB | 24.1 | 13 |
| hhudson/background_processing | 21.1 | 6 |
| hhudson/code_standard_tracking | 21.1, 21.2 | 47 |
| Hritik-del/Connecto | 23.1 | 3 |
| icerstop/apteka-apex | 24.1 | 32 |
| Indirachunduri/Helpdesk-Ticketing-Application (f110) | 20.2 | 336 |
| insum-labs/translate-apex | 21.1 | 11 |
| iwanhe/pandawa (frits) | 24.1 | 43 |
| iwanhe/pandawa (incident-tracking) | 20.2, 24.2 | 158 |
| iwanhe/pandawa (p-track) | 18.1, 24.2 | 233 |
| JackNoArms/SISAP | 23.1 | 42 |
| jariolaine/apex-blog | 24.1 | 49 |
| jdoppelreiter/apex_ai_agent | 24.2 | 16 |
| jkvetina/core | 22.1 | 34 |
| jkvetina/MASTER | 23.2, 24.1 | 39 |
| jkvetina/PMP | 20.2 | 9 |
| jkvetina/Quiz-Engine | 22.1 | 9 |
| jkvetina/TRIPS | 23.1 | 7 |
| jpromocion/apex-j-imputador | 22.1 | 12 |
| jpromocion/apex-j-recetario | 26.1 | 22 |
| jpromocion/fantasy-total-j | 26.1 | 34 |
| ju81br/people_oracle_apex | 24.2 | 11 |
| juh-rr/Pousada-Ypua | 24.1 | 23 |
| Jurklein/aloia_forum | 23.1, 24.1 | 25 |
| MAASiveEUProject/maasive | 24.2 | 100 |
| mmelgarejogit/TP-IS2 | 24.2 | 70 |
| mt-ag/apex-excel-gateway | 21.1, 21.2 | 48 |
| mt-ag/quasto | 23.2, 24.1 | 13 |
| ntamen1977/leave-management-apex | 24.2 | 13 |
| OanaSpatacean/Train_ticket_management | 23.1 | 15 |
| OliverLemm/apex-visualizer | 20.2, 24.1, 24.2, 26.1, 26.2 | 34 |
| oracle-devrel/oci-ai-industry-dbsolutions (ai-for-financialservices) | 24.2 | 132 |
| oracle-samples/apex-sert | 24.2 | 108 |
| praveensehgal/apex-feedback-hub | 24.2 | 35 |
| Pretius/pretius-apex-lifecycle-aligned-sample-customers | 22.1 | 132 |
| riskpy/risk | 24.1 | 18 |
| RonnyWeiss/APEX-Material-BI-Dashboard | 21.2 | 11 |
| Saibot01/SolSGE | 24.2 | 157 |
| SebastianZlotek/Online-store-using-Oracle-Apex | 22.2 | 28 |
| Shr3yash/AI-Driven-Site-Feasibility | 24.2 | 10 |
| thatslimdude/HOSPITAL-MANAGEMENT-SYSTEM-SYSTEM | 24.2 | 22 |
| uhellstr/formula1-statistics-database | 23.1 | 33 |
| United-Codes/uc_ai | 24.2 | 26 |
| Waseam2/oracle-apex-application | 22.1, 23.2 | 51 |
| zorantica/dome | 19.2 | 64 |
| zzedgat2012/aureo | 26.1 | 12 |

### Second unseen set

| Repository | APEX version | Pages |
|---|---|---:|
| rcm72/insight-loader | 24.2 | 7 |
| giovliguori/ClickAdvisor-progetto-Basi-di-dati | 22.2 | 10 |
| boonebytes/stfc-community-bot | 21.1 | 35 |
| danmadeira/apex-basico | 21.1 | 19 |
| varfmx21/habit-flow-app | 24.1 | 27 |
| ChkBuk/wilmafin | 24.2 | 9 |
| zlovtnik/uscisApex | 24.2 | 9 |
| vsmahankali/sample-apex-application | 24.2 | 9 |
| rallen2010/apex-flowsforAPEX-taskInbox | 20.1 | 15 |
| xkozs01/apex_workshop_CS_2024 | 24.1, 24.2 | 14 |
| akashkataria766/Public-Grievance-Redressal-System | 26.1+ | 10 |
| vichencho/dosruedas | 26.1+ | 155 |
| pkunzel/apex-pwa-reference | 26.1+ | 16 |
| devoratecsolutions-design/Apexlang-finansije | 26.1+ | 263 |
| juanjmerono/sample-cards | 26.1+ | 26 |
| vichencho/drm_bici | 26.1+ | 131 |
| apexrest-dev/apexrest | 26.1+ | 803 |
| bozsikarmand/ai-db-insights | 26.1+ | 33 |
| ash2osh/APEX_THEME_FACTORY | 26.1+ | 130 |
| caotrinhthinh/Oracle_apex | 26.1+ | 48 |

---

<a id="arabic"></a>

# مُختبَر على تطبيقات Oracle APEX حقيقية

[English](#english) | **العربية**

نقيس كاشِف على تطبيقات Oracle APEX نشر أصحابها كودها المصدري، ونقرأ يدويًا كل نتيجة عالية أو حرجة في كود APEX وPL/SQL فيها. نستخدم ثلاث مجموعات:

| المجموعة | ما هي | صفحات APEX |
|---|---|---:|
| مجموعة العمل | 55 تطبيقًا، من APEX 18.1 إلى 26.2. نحسّن كاشِف عليها، فأرقامها تجامله | 2,714 |
| الأولى غير المرئية | 10 مستودعات فُحصت بعد تجميد كود 1.7.1، واستُخدمت للتحسين بعد ذلك | 533 |
| الثانية غير المرئية | 20 مستودعًا فُحصت بعد تجميد كود 1.8.0: عشرة تصديرات SQL وعشرة APEXlang | 1,769 |

## على تطبيقات لم يرها كاشِف

هذا ما يتوقعه مستخدم جديد. في كود APEX وPL/SQL من المجموعة الثانية: **4 من 44 نتيجة عالية أو حرجة كانت كاذبة (9%)**. وفي
المجموعة الأولى بإصدار 1.7.1 كانت 5 من 31 (16%). العيّنتان صغيرتان، وتطبيق واحد زيادة أو نقصًا يغيّر النسبة.

في سبعة من المستودعات العشرين نتيجة عالية أو حرجة في ذلك الكود. ومن الصحيحة منها: رموز وصول وكلمات مرور مكتوبة في الكود، واستعلامات
تُبنى من عناصر الصفحة، وتطبيقات بلا مصادقة. واثنان من السبعة لمؤلف واحد، وفيهما الصفحة نفسها وفي كل منهما 9 من النتائج الـ 44.

**خارج كود APEX النتيجة أسوأ بكثير.** في المستودعات نفسها أدوات وسكربتات بلغات Python وC#‎ وTypeScript. أحدها أداة للمطورين
بلغة TypeScript فيها 126 نتيجة عالية، معظمها كاذب في قراءتنا. وفي بقية السكربتات 10 من 19 كاذبة. وفي مستودع آخر نسخة من GitHub
runner أعطت ملفات C فيها 1,674 نتيجة كاذبة. أما مجلدات تعليمات المساعدات الذكية (`.agents/`) فاستُبعدت ولم تُراجَع.

بعد القياس أصلحنا أسباب النتائج الكاذبة في كود APEX وجزءًا من غيرها قبل إصدار 1.8.0. ولم نَعُدّ من جديد، لأن رقمًا أفضل على
هذه المستودعات لم يعد يدل على ما سيحدث في كود جديد.

## ما يفوت كاشِف

لا أحد يملك قائمة بكل نقاط الضعف في هذه التطبيقات، فنقيس شيئًا أضيق: ينزع `bench/apex_recall.py` حماية كتبها أصحاب التطبيق فعلًا
(متغير ربط أو تهريب أو `dbms_assert`)، ثم ينظر هل يُبلّغ كاشِف عن الموضع.

| الحماية المنزوعة | مجموعة العمل | الثانية غير المرئية |
|---|---:|---:|
| متغير ربط استُبدل بدمج النص | 91 من 91 | 10 من 10 |
| حذف `dbms_assert` | 3 من 3 | لم توجد |
| حذف تهريب عنصر صفحة | 12 من 14 | 1 من 1 |
| القيمة الخام بدل `apex_escape` | 24 من 24 | 1 من 1 |
| حذف تهريب قيمة مقروءة من جدول | 10 من 15 | 0 من 5 |

السطر الأخير قصور حقيقي. لا يُبلَّغ عن قيمة من جدول إلا إذا أظهر الكود المفحوص أن مستخدمًا يكتبها، فافحص التطبيق كاملًا مع
حزمه لا صفحة واحدة. وبعض هذه الحالات لا خطر فيه أصلًا (تواريخ ونصوص ثابتة). ولا يقول هذا القياس شيئًا عن أنواع لا تمثّلها حماية
منزوعة، مثل غياب التفويض.

## على مجموعة العمل

| | كاشِف 1.7.0 | 1.7.1 | 1.8.0 | 1.8.1 |
|---|---:|---:|---:|---:|
| تطبيقات اكتمل فحصها خلال عشر دقائق | 49 من 55 | 55 من 55 | 55 من 55 | 55 من 55 |
| النتائج العالية والحرجة | غير مكتمل | 224 | 224 | 221 |
| منها ما نعرف أنه كاذب | | 11 | 6 | 6 |

عند إعادة الفحص بنسخة 1.8.0 المنشورة إلى جانب 1.8.1 كان العدد 223 لا 224. والفرق الوحيد بين النسختين تنبيهان مكرران لم يعد 1.8.1
يُبلّغ عنهما.

**تصحيح.** نشرنا مع 1.7.1 أن 9 نتائج من 224 كاذبة. وعند قراءتها من جديد وجدنا اثنتين أخريين كاذبتين: طلبان إلى خادم ثابت
أُبلغ عنهما كأن المستخدم يختار الخادم. العدد الصحيح 11.

أربع من الست الباقية موضع واحد يُبلَّغ عنه من أربع صفحات، والفرع الخطر فيه يحتاج معاملًا لا تمرره أي صفحة. استغرق أبطأ تطبيق
69 ثانية على أربعة أنوية مع أربعة فحوص في الوقت نفسه. واستُبعدت ملفات ‎.js و‎.css المنفصلة.

## 1.8.1: خارج APEX، والقيم التي لا نُبلّغ عنها

**اللغات الأخرى.** ضبطنا القواعد على 77 مشروعًا عامًا، ثم فحصنا 20 مشروعًا لم تُستخدم. انخفضت النتائج العالية والحرجة من 163 في 1.8.0
إلى 83. نحو ثلثيها من مشروع واحد، وكثير من الباقي ما زال كاذبًا. قرأنا هذه الـ 83 ثم أصلحنا سببين آخرين، فأي رقم جديد يحتاج
مشاريع جديدة.

**القيم المقروءة من جدول.** من 20 موضعًا نزعنا منها التهريب، لا يُبلَّغ عن 10. قرأنا العشرة كلها: تواريخ منسّقة، وأعداد، وأسماء
مهام، وقيم يديرها المسؤولون. لم نجد موضعًا يكتبها فيه زائر، فبقيت القاعدة كما هي.

## ما الذي تغيّر في 1.8.0

- **APEXlang.** تُحلَّل ملفات `.apx`، الجديدة في APEX 26.1، كما تُحلَّل تصديرات SQL.
- **إعدادات التصديرات الحديثة.** أظهر فحص التطبيقات نفسها بالصيغتين أن كاشِف كان يتجاهل إعدادات التطبيق في التصديرات منذ APEX 22،
  ويقرأ أحد رموز حماية الصفحة معكوسًا، ولا يقرأ الخصائص المسمّاة في APEX 24.2.
- **القيمة المهرَّبة لم تعد تُخفي القيمة الخام** التي بعدها في الاستدعاء نفسه.

## ما الذي تغيّر في 1.7.1

- **التهريب داخل دالة مساعدة.** صار `return apex_escape.html(p);` يحمي من يستدعي الدالة أيضًا، لـ HTML فقط وليس لـ SQL.
- **أنواع البيانات.** الرقم والتاريخ والقيمة المنطقية والعلامة المكوّنة من حرف واحد لا تحمل نص هجوم.
- **تنزيل الملفات.** ما يكتبه الإجراء بعد `owa_util.mime_header('text/csv')` ملف وليس صفحة، فلا يُعدّ HTML داخله حقن سكربت.
  ويبقى كذلك إن كان النوع `text/html` أو غير معروف.
- **ما يشبه الأسرار وليس منها.** البصمات في تصديرات APEX 26، والصور والخطوط المخزَّنة نصًا، وأسماء الملفات،
  و`.env.example`، والمفاتيح العامة.
- **السرعة.** بعض التطبيقات التي فيها بضعة ميغابايت من PL/SQL وJavaScript لم يكن فحصها يكتمل في عدة دقائق.

لكل إصلاح اختبارات للكود الآمن ولنظيره غير الآمن الذي يجب أن يبقى مبلَّغًا عنه.

## ما لا تعنيه هذه الأرقام

- لا تعني أن كاشِف يجد كل نقطة ضعف. لا توجد أداة تفعل ذلك، ولا نعرف كم مشكلة حقيقية فاتته في هذه التطبيقات.
- أجرى المراجعة مشروع كاشِف نفسه وليس جهة مستقلة، وللنتائج العالية والحرجة فقط.
- التطبيقات المنشورة كثيرًا ما تكون تجريبية أو أدوات صغيرة، وقد تختلف عنها تطبيقات المؤسسات الكبيرة.
- القائمة تذكر الكود المستخدم، ولا تذكر أي تطبيق فيه نتيجة. ننشر المجاميع فقط.

## أعد القياس بنفسك

المستودعات مع رقم الإيداع الدقيق لكل منها في الملف `bench/apex_corpus.tsv` ضمن الكود المصدري:

```bash
python bench/apex_corpus.py ~/apex-corpus
```

يُنزّل الأمر التطبيقات ويفحصها ويطبع المجاميع، ومع `--holdout` أو `--holdout-180` يفعل ذلك للمجموعتين غير المرئيتين.
ثم ينزع `python bench/apex_recall.py ~/apex-corpus` الحمايات. أما أعداد الإنذارات الكاذبة فمن المراجعة اليدوية.

قائمة التطبيقات كاملة في [النسخة الإنجليزية](#the-applications).
