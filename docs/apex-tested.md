<a id="english"></a>

# Tested on real Oracle APEX applications

**English** | [العربية](#arabic)

Kashif 1.7.1 was run on 55 Oracle APEX applications that their owners published as source code: 2,714 pages, exports from
APEX 18.1 to 26.2, between 3 and 336 pages each. Every high or critical finding in them was then read by hand.

## Results

| | Kashif 1.7.0 | Kashif 1.7.1 |
|---|---:|---:|
| Applications scanned to the end | @VDONE@ of 55 | @ZDONE@ of 55 |
| High and critical findings | @VHI@ | @ZHI@ |
| Of these, false positives | @VFP@ | @ZFP@ |

@NOTE_EN@

## What changed because of these applications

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
  applications it missed. A simple text search for risky patterns, on part of them, found nothing it had missed.
- The review was done by the Kashif project, not by an independent party, and only for high and critical findings.
- Published applications are often demos or small tools. Large in-house applications may look different.
- APEXlang files (`.apx`, new in APEX 26.1) are searched for secrets only. Export the application as SQL to have it analysed.
- The list says which code was used, not which application has a finding. We publish totals only.

## Repeat the measurement

The repositories, with the exact commit of each, are in `bench/apex_corpus.tsv` of the source code:

```bash
python bench/apex_corpus.py ~/apex-corpus
```

It downloads the applications, scans them and prints the totals. The counts of false positives come from the manual review.

## The applications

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

---

<a id="arabic"></a>

# مُختبَر على تطبيقات Oracle APEX حقيقية

[English](#english) | **العربية**

شغّلنا كاشِف 1.7.1 على 55 تطبيق Oracle APEX نشر أصحابها كودها المصدري: 2,714 صفحة، بتصديرات من APEX 18.1 إلى 26.2،
وفي كل تطبيق من 3 إلى 336 صفحة. ثم قرأنا يدويًا كل نتيجة عالية أو حرجة فيها.

## النتائج

| | كاشِف 1.7.0 | كاشِف 1.7.1 |
|---|---:|---:|
| تطبيقات اكتمل فحصها | @VDONE@ من 55 | @ZDONE@ من 55 |
| النتائج العالية والحرجة | @VHI@ | @ZHI@ |
| منها إنذارات كاذبة | @VFP@ | @ZFP@ |

@NOTE_AR@

## ما الذي تغيّر بسبب هذه التطبيقات

- **التهريب داخل دالة مساعدة.** صار `return apex_escape.html(p);` يحمي من يستدعي الدالة أيضًا، لـ HTML فقط وليس لـ SQL.
- **أنواع البيانات.** الرقم والتاريخ والقيمة المنطقية والعلامة المكوّنة من حرف واحد لا تحمل نص هجوم.
- **تنزيل الملفات.** ما يكتبه الإجراء بعد `owa_util.mime_header('text/csv')` ملف وليس صفحة، فلا يُعدّ HTML داخله حقن سكربت.
  ويبقى كذلك إن كان النوع `text/html` أو غير معروف.
- **ما يشبه الأسرار وليس منها.** البصمات في تصديرات APEX 26، والصور والخطوط المخزَّنة نصًا، وأسماء الملفات،
  و`.env.example`، والمفاتيح العامة.
- **السرعة.** بعض التطبيقات التي فيها بضعة ميغابايت من PL/SQL وJavaScript لم يكن فحصها يكتمل في عدة دقائق.

لكل إصلاح اختبارات للكود الآمن ولنظيره غير الآمن الذي يجب أن يبقى مبلَّغًا عنه.

## ما لا تعنيه هذه الأرقام

- لا تعني أن كاشِف يجد كل نقطة ضعف. لا توجد أداة تفعل ذلك، ولا نعرف كم مشكلة حقيقية فاتته في هذه التطبيقات. بحثنا نصيًا
  عن الأنماط الخطرة في جزء منها، ولم نجد شيئًا فاته.
- أجرى المراجعة مشروع كاشِف نفسه وليس جهة مستقلة، وللنتائج العالية والحرجة فقط.
- التطبيقات المنشورة كثيرًا ما تكون تجريبية أو أدوات صغيرة، وقد تختلف عنها تطبيقات المؤسسات الكبيرة.
- ملفات APEXlang (‏`.apx`، الجديدة في APEX 26.1) يُبحث فيها عن الأسرار فقط. صدّر التطبيق بصيغة SQL ليُحلَّل.
- القائمة تذكر الكود المستخدم، ولا تذكر أي تطبيق فيه نتيجة. ننشر المجاميع فقط.

## أعد القياس بنفسك

المستودعات مع رقم الإيداع الدقيق لكل منها في الملف `bench/apex_corpus.tsv` ضمن الكود المصدري:

```bash
python bench/apex_corpus.py ~/apex-corpus
```

يُنزّل الأمر التطبيقات ويفحصها ويطبع المجاميع. أما أعداد الإنذارات الكاذبة فمن المراجعة اليدوية.

قائمة التطبيقات كاملة في [النسخة الإنجليزية](#the-applications).
