# Metodologi

## Prinsip

JejakIzin menilai _capability exposure_ yang dideklarasikan manifest. Ia tidak menilai reputasi
vendor, niat developer, keamanan implementasi, atau perilaku runtime.

## Unit analisis

Satu finding dibentuk dari nilai izin dan sumber deklarasinya:

- `required` — aktif sebagai bagian instalasi atau consent utama;
- `optional` — baru dapat diminta kemudian;
- `host` — origin yang dapat diakses extension;
- `content-script` — origin tempat content script dideklarasikan;
- `declared` — kemampuan dalam PBOM.

Optional permission mendapat bobot lebih rendah, tetapi tidak dianggap tidak berisiko.

## Exposure score

Enam finding dengan bobot tertinggi dijumlahkan, lalu ditambah penalti breadth kategori dan unknown
permission. Finding dengan severity tertinggi juga menetapkan batas bawah level inventory sehingga
satu capability critical tidak dapat tersembunyi di balik total numerik rendah. Nilai dibatasi pada
0–100.

| Level    | Rentang |
| -------- | ------- |
| Info     | 0–7     |
| Low      | 8–25    |
| Medium   | 26–50   |
| High     | 51–75   |
| Critical | 76–100  |

Skor bukan probabilitas insiden dan tidak layak dipakai sebagai ranking keamanan produk.

## Host permissions

`<all_urls>` dan `*://*/*` mendapat level critical. Pattern wildcard mendapat level high. Origin
HTTPS spesifik mendapat level low. Penilaian breadth terpisah dari API permission karena kombinasi
keduanya menentukan kemampuan nyata extension.

## OAuth

Rule eksak dipakai untuk scope umum. Heuristik hanya digunakan untuk istilah seperti `readonly`,
`send`, `modify`, `delete`, `admin`, dan scope layanan yang sangat luas. Scope yang belum dikenal
ditandai medium dan masuk daftar unknown, bukan dianggap aman.

## Permission drift

Diff membandingkan nilai permission, score, dan level antar-inventory. Verdict `expanded` muncul bila
score naik atau izin high/critical ditambahkan. Diff tidak membuktikan bahwa release baru berbahaya;
ia menandai perubahan yang memerlukan review dan komunikasi consent.
