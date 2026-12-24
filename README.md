# scripts

Userscripts, mobile builds only.

## di-interceptor-mobile

SpectrumSurveys / SurveyRouter hardening layer for mobile browsers (Android: Firefox + Violentmonkey, or Kiwi + Violentmonkey).

- `di-interceptor-mobile/di-interceptor-mobile.user.js` — the script (`4.0.0-mobile`)
- `di-interceptor-mobile/README.md` — install notes, feature list, diff vs the desktop build, known limits

Quick install (Violentmonkey): create a new script from URL and paste the raw link:

```
https://raw.githubusercontent.com/DevHaiderAli2000/script/main/di-interceptor-mobile/di-interceptor-mobile.user.js
```

Verify it loaded by opening any Spectrum page and looking for this line in the console:

```
[DI-m 4.0] active { host: …, sid: …, mobile: true, spectrum: true, … }
```
