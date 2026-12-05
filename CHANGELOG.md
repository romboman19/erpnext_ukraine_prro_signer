# Changelog

## 0.3.0 — 2026-12-05

- ключі нового покоління (ДСТУ 7564 «Купина»): підпис хешем Купина-256 і
  `signingCertificateV2` з цим хешем; хеш вибирається за алгоритмом підпису сертифіката;
- контейнери PBES2 нового формату (KDF на KMAC Купини + Калина-CBC-256) розшифровуються
  через `algo.storeload`; ГОСТ-контейнери, як і раніше, обробляє gost89;
- перевірка CMS із Купиною (`unwrap`), зокрема на тестовому підписі ЦЗО;
- нові залежності `dstu7564` і `dstu7624` (той самий автор, що й у jkurwa);
- 7 нових тестів: еталонні вектори ДСТУ 7564 і KDF, підпис Купиною, контейнер на Калині.

## 0.2.2 — 2026-12-05

- jkurwa 1.21.11 → 1.23.2: захист підпису ДСТУ-4145 від timing-атак
  Minerva/TPM-FAIL (nonce доповнюється до сталої довжини), розбір ключів ЦСК
  з OID-кривою, виправлення кривої 191 біт і читання .jks (`util.invert`),
  підтримка контейнерів PBES2 з Калиною (ДСТУ 7624);
- gost89 0.1.11 → 0.1.12: завантаження ключа враховує таблицю замін контейнера;
- `jk.Box` отримує `algo.hashes` замість застарілого `algo.hash`;
- `npm audit fix`: high `body-parser` (GHSA-27r3-jxmh-p828) і moderate `qs`
  (GHSA-6pq8-jhm2-2vcw).

## 0.2.1 — 2026-10-06

- Node 24 LTS (`node:24-alpine`, зафіксований digest) замість Node 20, підтримку
  якого завершено у квітні 2026;
- `npm audit fix`: усунено critical `proxy-addr` (GHSA-jqcg-44mw-7w3h) і
  moderate `qs`/`body-parser`/`express`;
- тест вимоги ДПС: CMS містить лише сертифікат підписувача, без CRL, з eContent;
- відповідність перевірено на описі API ДПС від 17.08.2026 — вимоги до підпису
  (ДСТУ 4145, CAdES-E-T, signature-time-stamp) не змінилися.

## 0.2.0 — 2026-07-14

- attached ДСТУ-4145 CAdES-E-T для online та CAdES-BES для offline;
- обов'язковий сертифікат підписувача, перевірка строку чинності й явні помилки TSP;
- криптографічно перевірений unwrap підписаних квитанцій;
- constant-time API key, канонічний base64, size/concurrency/time limits і TSP SSRF guard;
- non-root reproducible Docker image, healthcheck, graceful shutdown, CI та 9 тестів.
