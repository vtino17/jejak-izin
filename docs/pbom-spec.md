# JejakIzin PBOM v1

Permission Bill of Materials (PBOM) adalah dokumen JSON yang mendeskripsikan kemampuan aplikasi atau
agent dalam format yang dapat di-review dan dibandingkan oleh mesin.

```json
{
  "schema": "jejakizin.pbom.v1",
  "name": "Meeting Agent",
  "version": "1.0.0",
  "permissions": [
    {
      "value": "email.send",
      "category": "communications",
      "level": "high",
      "reason": "Mengirim setelah approval eksplisit.",
      "optional": true
    }
  ]
}
```

## Field

- `schema` wajib bernilai `jejakizin.pbom.v1`;
- `name` wajib berupa nama produk;
- `version` opsional, tetapi disarankan untuk permission drift;
- `permissions[].value` wajib dan harus stabil antarversi;
- `category` memakai kategori inventory JejakIzin;
- `level` adalah `info`, `low`, `medium`, `high`, atau `critical`;
- `reason` menjelaskan kebutuhan pengguna, bukan detail implementasi;
- `optional` menyatakan kemampuan baru diminta pada alur tertentu.

PBOM adalah self-attestation. Code review tetap diperlukan untuk memverifikasi kelengkapannya.
