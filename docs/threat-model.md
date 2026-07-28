# Threat model

## Aset

- manifest yang dapat mengungkap arsitektur aplikasi;
- inventory dan baseline internal sebelum release;
- policy CI tentang izin yang dapat diterima.

## Batas kepercayaan

Dashboard membaca file melalui browser dan tidak memiliki backend. CLI membaca file lokal dan hanya
menulis laporan bila `--output` diberikan. Tidak ada token atau secret yang dibutuhkan.

## Ancaman dan mitigasi

| Ancaman                           | Mitigasi                                                   |
| --------------------------------- | ---------------------------------------------------------- |
| Manifest dikirim ke operator      | Tidak ada backend, telemetry, analytics, atau remote model |
| Unknown permission dianggap aman  | Unknown diberi level medium dan penalti score              |
| File besar membekukan dashboard   | Import dashboard dibatasi 2 MB                             |
| Laporan CLI terbaca pengguna lain | File `--output` dibuat dengan mode `0600`                  |
| Rule berubah tanpa review         | Test, sumber resmi, dan permission drift pada pull request |
| Scanner dianggap audit menyeluruh | Batas interpretasi tampil pada dashboard dan dokumentasi   |

## Di luar cakupan

- dynamic code loading, supply-chain compromise, dan perilaku runtime;
- validasi OAuth redirect URI, PKCE, token storage, atau server authorization;
- audit source code extension dan native messaging host;
- pembuktian bahwa deklarasi PBOM lengkap atau jujur.
