# JejakIzin

**Apa yang sebenarnya kamu berikan?**

JejakIzin adalah permission observatory local-first untuk Chrome extension, OAuth application, dan
aplikasi agent. Ia mengubah manifest menjadi inventory yang dapat dibaca manusia dan mesin,
menjelaskan capability exposure, serta menangkap permission drift antar-release.

> JejakIzin menilai kemampuan yang dideklarasikan. Ia bukan antivirus, runtime sandbox, atau bukti
> bahwa sebuah aplikasi aman maupun berbahaya.

## Mengapa ini berguna?

Daftar izin biasanya tersebar dalam manifest, consent screen, dokumentasi, dan konfigurasi agent.
Perubahan satu scope dapat memperluas kemampuan aplikasi secara drastis tetapi mudah tenggelam dalam
code review. JejakIzin membuat perubahan tersebut eksplisit dan dapat dijadikan policy CI.

## Fitur

- Dashboard React yang memproses file sepenuhnya di browser.
- CLI `scan` dan `diff` dengan output teks atau JSON.
- Dukungan Chrome Manifest V3: required, optional, host, dan content-script matches.
- Dukungan daftar OAuth scope Google, GitHub, dan heuristik scope generik.
- Spesifikasi terbuka `jejakizin.pbom.v1` untuk kemampuan aplikasi agent.
- Exposure score dengan evidence, rekomendasi, dan unknown-permission penalty.
- Permission drift antarversi.
- CI policy melalui `--fail-on high`.
- Sample manifest fiktif, test unit/integrasi, threat model, dan GitHub Actions.

## Struktur

```text
apps/
  cli/          CLI untuk developer dan CI
  dashboard/    UI local-first untuk audit dan diff
packages/
  core/         parser, rule engine, scoring, dan inventory diff
samples/        Chrome, OAuth, dan PBOM fixtures
docs/           metodologi, PBOM spec, dan threat model
```

## Mulai

```bash
corepack enable
pnpm install
pnpm build
pnpm scan:sample
pnpm dev
```

Dashboard berjalan di `http://localhost:5175`.

## CLI

```bash
# Laporan manusia
node apps/cli/dist/index.js scan samples/chrome-focused.json

# JSON untuk pipeline
node apps/cli/dist/index.js scan samples/oauth-google.json --json

# Tangkap eskalasi
node apps/cli/dist/index.js diff \
  samples/chrome-focused.json \
  samples/chrome-risky.json

# Gagalkan CI bila exposure high atau critical
node apps/cli/dist/index.js scan \
  samples/chrome-risky.json \
  --fail-on high
```

## Format OAuth

```json
{
  "name": "Research assistant",
  "version": "1.0.0",
  "scopes": ["openid", "email", "https://www.googleapis.com/auth/drive.readonly"],
  "optional_scopes": ["https://www.googleapis.com/auth/gmail.send"]
}
```

Lihat [PBOM specification](docs/pbom-spec.md) untuk aplikasi agent.

## Quality gate

```bash
pnpm check
pnpm audit --prod
```

## Dasar referensi

- [Chrome extension permissions](https://developer.chrome.com/docs/extensions/reference/permissions-list)
- [Chrome manifest format](https://developer.chrome.com/docs/extensions/reference/manifest)
- [Google OAuth scopes](https://developers.google.com/identity/protocols/oauth2/scopes)
- [GitHub OAuth scopes](https://docs.github.com/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps)

Rule JejakIzin adalah interpretasi konservatif atas capability teknis dan dapat diperdebatkan melalui
issue atau pull request.

## Lisensi

MIT. Seluruh sample bersifat fiktif dan tidak memuat credential.
