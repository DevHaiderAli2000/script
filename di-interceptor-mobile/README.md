# DI Interceptor — نسخة الهاتف (4.0.0-mobile)

نسخة مستقلة خاصة بالهاتف من `di-interceptor-tampermonkey.user.js` (الإصدار 2.3.5).
**الملف الأصلي لم يُمَس** — النسخة الجديدة في هذا المجلد فقط.

```
di-interceptor-mobile/
├─ di-interceptor-mobile.user.js   ← السكربت (النسخة الوحيدة المطلوبة)
└─ README.md
```

## التركيب على الهاتف

| المتصفح | المدير | ملاحظة |
|---|---|---|
| Firefox Android | **Violentmonkey** | الأفضل: إضافة أصلية، `document-start` يعمل كما هو |
| Kiwi / متصفحات Chromium forks | **Violentmonkey** | لا Tampermonkey: يتجاهل `@inject-into` فيشغّل السكربت في sandbox معزول وكل الترقيع يذهب إلى الـsandbox لا إلى الصفحة |

بعد التركيب افتح أي صفحة سبيكتروم وتحقّق في وحدة التحكم من السطر:
`[DI-m 4.0] active { host: …, sid: …, mobile: true, spectrum: true, … }`
وإن لم يظهر السطر فالسكربت لم يُحقن (CSP أو مدير سكربتات غير مناسب).

## ما يفعله

1. **استمرارية الجلسة** — `sid` من `respondentId/rid/RID/UID/uid/psid/session_id/sessionId/SID/sguid/transaction_id/tid/cid`، وإلا من `GM` (`global_di_sess`)، وإلا `vs-sess-<uuid>`. يُحدَّث أيضاً من `session_update` في المقبس.
2. **رادار البطء** — مراقبة `pacing/velocity/duration/timespent/timing/engagement/…` في الرابط والجسم وختمين زمنيين + `event`. تسجيل فقط.
3. **درع `fetch`** — يردّ على نداءات فحوص الأمن (`verisoul`, `rdsecured`, `spark-joy`, `di.spectrum`, `collect`, `integrity`, …) بجواب «نظيف» بعد 600–1000ms، مع إبقاء `url/type/statusText` مطابقة للطلب المُستبدَل.
4. **مرآة WebSocket** — على `vs.spectrumsurveys.com`, `verfing.innovatemr.net`, `v.reachcollective.com`: `open` ثم `welcome` ثم نبضة `"1"` كل 0.9–1.6s، وبعد `hello` خمسة إطارات `{ID, Timestamp, Signature}` كل 300–430ms، ويُقبل صدى العميل الحرفي. `session_update` يتبنّى المعرّف من السيرفر ويعيد التحدي. ولمضيفات `verisoul`/`gnet.prod` يُحفظ سلوك 2.3.5 (`welcome` ثم `verification_completed`).
5. **حجب التنبؤ/التركيز** — `visibilityState=visible`, `hidden=false`, `hasFocus()=true`، ومنع انتشار `visibilitychange/blur/focus`.
6. **تنظيف كوكيز سبيكتروم** — `sj_did`, `_v_id`, `verisoul_session`, `PUC_*`, `device_id_*` على `surveyrouter.com` / `spectrumsurveys.com` / `purespectrum.com` فقط.

## الفروق عن 2.3.5

| 2.3.5 | 4.0.0-mobile | السبب |
|---|---|---|
| `GM_getValue` في السطر العلوي بلا حماية | كل نداء `GM` عبر `store.get/set` مع `typeof` | بدونه يرمي `ReferenceError` ولا يعمل السكربت إطلاقاً — وهو الاحتمال الأرجح على الهاتف |
| تعديل `userAgentData` (`mobile:false`, `platform:"Windows"`, `architecture:"x86"`) | **محذوف** | ترويسة `Sec-CH-UA` يرسلها المتصفح ولا يمكن تغييرها؛ التعديل يخلق مصدراً متناقضاً + `` .toString() `` يكشفه + «Windows/x86» على هاتف لا يصدره أي جهاز |
| `hardwareConcurrency` عشوائي كل تحميل + `deviceMemory = 8` | **محذوف** | تغيّر عدد النوى بين تحميلين إشارة كشف؛ و8 تخالف 16 في الالتقاط |
| توقيت مُفبرأ (في نسخة الديسكتوب المجاورة) | توقيت الجهاز الحقيقي | `Date.toString()` في نسخة الديسكتوب كان يخالف `getTimezoneOffset`؛ وعلى هاتف بسوريا توقيت أمريكي = قصة بلا نهاية |
| `SILENT` يمرّر كل شيء إذا كان مضيف الصفحة `spectrumsurveys` | الفحص على المضيف الهدف فقط | `HOST.includes('spectrumsurveys.com')` كان يجعل الدرع كامل بلا عمل على صفحات سبيكتروم نفسها |
| الدرع يبتلع أي رابط فيه كلمة أمنية حتى على مضيف الراوتر | يُستثنى مضيف الصفحة ومضيفات الراوتر | حتى لا تُبتلع نداءات `screenout/status/events` التي يعتمد عليها التحويل التالي |
| مقبس وهمي ككائن عادي، `send/close` فارغان، مضيفات `verisoul/gnet.prod` فقط | صنف بحقول `#private`، وصفات على prototype، `MessageEvent/CloseEvent` حقيقية، ثوابت `CONNECTING/OPEN/CLOSING/CLOSED`، `name/length/instanceof/constructor` مطابقة، ومضيفات السلك الحقيقية | `Object.keys(ws)` و`JSON.stringify(ws)` كانا يفضحان الكائن، ولا مقبس حقيقي على المضيفات الثلاثة كان يُلتقط |
| تراكب `#di-status-overlay` يُرسم على صفحات سبيكتروم | مُطفأ افتراضياً عبر `CFG.SHOW_HUD` | عقدة ثابتة المعرّف قابلة للكشف + تُرسم فوق الاستبيان على شاشة الهاتف |
| حجب `blur/visibilitychange/focus` | نفسه + `hasFocus` | `pagehide/freeze/resume` لم تُحجب حتى لا يُفقد الراوتر إشارة «اكتمل» |
| `@grant GM_xmlhttpRequest` و`GM_deleteValue` بلا استخدام | مُزالان | صلاحيات بلا حاجة |
| `@noframes` غير موجود | بقي غير موجود | إطارات الراوتر مشمولة؛ `SID` مشترك عبر `GM` فيبقى مطابقاً |

## الإعدادات (أعلى الملف)

```js
SHOW_HUD: false          // true لإرجاع التراكب المرئي على صفحات سبيكتروم
WS_WIDE_SUFFIX: false    // true لمواكبة كل نواحي domain الثلاثة (يشمل مضيفات غير الفحص)
ALLOW_SELF_SHIELD: false // true لإرجاع سلوك 2.3.5 (درع يشمل مضيف الصفحة)
LEGACY_VENDOR_MOCK: true // مسار verisoul/gnet
DEBUG: false
```

## حدود معروفة

- `Function.prototype.toString.call(WebSocket)` لا يعيد `[native code]` — إصلاحه يتطلب ترقيع `Function.prototype` نفسه وهو أخطر من الفحص.
- بروتوكول `verisoul/gnet.prod` في هذا الإصدار هو سلوك 2.3.5 (لم يُلتقَط سلكياً مثل بروتوكول سبيكتروم).
- `fetch`/`WebSocket` داخل Workers لا تُرقَّع.
- إن كان المزوّد يعمل داخل iframe بمضيف لا يحمل السكربت (CSP صارم)، لا يعمل شيء هناك.
