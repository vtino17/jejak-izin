import { useMemo, useRef, useState } from 'react';
import {
  analyzeManifest,
  compareInventories,
  manifestKindLabel,
  type InventoryDiff,
  type PermissionFinding,
  type PermissionInventory,
  type RiskLevel,
} from '@jejak-izin/core';
import { expandedManifest, focusedManifest } from './demo';

const levels: RiskLevel[] = ['critical', 'high', 'medium', 'low', 'info'];
const levelLabels: Record<RiskLevel, string> = {
  critical: 'Kritis',
  high: 'Tinggi',
  medium: 'Sedang',
  low: 'Rendah',
  info: 'Info',
};

function download(filename: string, value: unknown) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }),
  );
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function levelCopy(level: RiskLevel) {
  if (level === 'critical') return 'Permukaan izin sangat luas';
  if (level === 'high') return 'Perlu justifikasi kuat';
  if (level === 'medium') return 'Perlu dilihat satu per satu';
  return 'Cakupan relatif terkendali';
}

function FindingCard({ finding }: { finding: PermissionFinding }) {
  return (
    <article className="finding">
      <span className={`risk-pill ${finding.level}`}>{levelLabels[finding.level]}</span>
      <div>
        <code>{finding.value}</code>
        <h3>{finding.title}</h3>
        <p>{finding.reason}</p>
        <small>{finding.recommendation}</small>
      </div>
      <div className="finding-meta">
        <span>{finding.category}</span>
        <span>{finding.source}</span>
        {!finding.known && <strong>rule belum ada</strong>}
      </div>
    </article>
  );
}

function DiffPanel({ diff }: { diff: InventoryDiff }) {
  return (
    <section className={`diff-panel ${diff.verdict}`}>
      <div>
        <p className="eyebrow">Permission drift</p>
        <h2>
          {diff.baseline.version ?? 'baseline'} → {diff.current.version ?? 'current'}
        </h2>
        <p>
          Exposure berubah{' '}
          <strong>
            {diff.scoreDelta >= 0 ? '+' : ''}
            {diff.scoreDelta}
          </strong>{' '}
          poin. Verdict: <b>{diff.verdict}</b>.
        </p>
      </div>
      <div className="diff-columns">
        <div>
          <span>Ditambahkan · {diff.added.length}</span>
          {diff.added.slice(0, 4).map((item) => (
            <code key={item.id}>+ {item.value}</code>
          ))}
          {!diff.added.length && <small>Tidak ada</small>}
        </div>
        <div>
          <span>Dihapus · {diff.removed.length}</span>
          {diff.removed.slice(0, 4).map((item) => (
            <code key={item.id}>− {item.value}</code>
          ))}
          {!diff.removed.length && <small>Tidak ada</small>}
        </div>
      </div>
    </section>
  );
}

export function App() {
  const [inventory, setInventory] = useState(() => analyzeManifest(focusedManifest));
  const [baseline, setBaseline] = useState<PermissionInventory>();
  const [filter, setFilter] = useState<RiskLevel | 'all'>('all');
  const [error, setError] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);
  const baselineRef = useRef<HTMLInputElement>(null);

  const diff = useMemo(
    () => (baseline ? compareInventories(baseline, inventory) : undefined),
    [baseline, inventory],
  );
  const visible = useMemo(
    () => inventory.findings.filter((finding) => filter === 'all' || finding.level === filter),
    [filter, inventory],
  );

  const readFile = async (file: File | undefined, asBaseline = false) => {
    if (!file) return;
    setError('');
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error('Batas file adalah 2 MB.');
      const parsed = JSON.parse(await file.text()) as unknown;
      const result = analyzeManifest(parsed);
      if (asBaseline) setBaseline(result);
      else setInventory(result);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'File tidak dapat dianalisis.');
    }
  };

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#" aria-label="JejakIzin, beranda">
          <span className="brand-mark" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          <span>
            <strong>JejakIzin</strong>
            <small>permission observatory</small>
          </span>
        </a>
        <div className="local-signal">
          <i /> 100% analisis lokal
        </div>
        <nav>
          <a href="#metode">Metode</a>
          <a href="https://github.com/vtino17/jejak-izin">GitHub ↗</a>
        </nav>
      </header>

      <main id="main">
        <section className="hero">
          <div>
            <p className="eyebrow">Permission bill of materials</p>
            <h1>
              Apa yang sebenarnya
              <br />
              kamu berikan?
            </h1>
            <p className="hero-copy">
              Baca manifest, lihat kemampuan, dan tangkap eskalasi izin sebelum tombol “Allow”.
              Tidak ada upload. Tidak ada token. Tidak ada tebakan niat.
            </p>
            <div className="hero-actions">
              <button className="primary" type="button" onClick={() => fileRef.current?.click()}>
                Audit manifest JSON
              </button>
              <button
                className="secondary"
                type="button"
                onClick={() => {
                  setBaseline(analyzeManifest(focusedManifest));
                  setInventory(analyzeManifest(expandedManifest));
                }}
              >
                Lihat demo permission drift
              </button>
            </div>
            <input
              ref={fileRef}
              className="visually-hidden"
              type="file"
              accept=".json,application/json"
              onChange={(event) => void readFile(event.target.files?.[0])}
            />
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
          </div>
          <aside className="hero-proof">
            <span>FORMAT YANG DIDUKUNG</span>
            <div>
              <strong>01</strong>
              <p>
                Chrome Manifest V3<small>permissions, hosts, content scripts</small>
              </p>
            </div>
            <div>
              <strong>02</strong>
              <p>
                OAuth scopes<small>Google, GitHub, dan scope generik</small>
              </p>
            </div>
            <div>
              <strong>03</strong>
              <p>
                PBOM terbuka<small>kemampuan agent yang self-declared</small>
              </p>
            </div>
          </aside>
        </section>

        <section className="report-header">
          <div>
            <p className="eyebrow">Laporan lokal</p>
            <h2>{inventory.target.name}</h2>
            <p>
              {manifestKindLabel(inventory.target.kind)}
              {inventory.target.version ? ` · v${inventory.target.version}` : ''} · dibuat{' '}
              {new Date(inventory.generatedAt).toLocaleTimeString('id-ID')}
            </p>
          </div>
          <div className="report-actions">
            <button type="button" onClick={() => baselineRef.current?.click()}>
              Pilih baseline
            </button>
            <button type="button" onClick={() => download('jejakizin-inventory.json', inventory)}>
              Ekspor PBOM ↓
            </button>
            <input
              ref={baselineRef}
              className="visually-hidden"
              type="file"
              accept=".json,application/json"
              onChange={(event) => void readFile(event.target.files?.[0], true)}
            />
          </div>
        </section>

        <section className="score-grid">
          <article className={`score-card ${inventory.summary.level}`}>
            <div
              className="score-ring"
              style={
                { '--score': `${inventory.summary.exposureScore * 3.6}deg` } as React.CSSProperties
              }
            >
              <span>
                <strong>{inventory.summary.exposureScore}</strong>/100
              </span>
            </div>
            <div>
              <p className="metric-label">Exposure score</p>
              <h2>{levelCopy(inventory.summary.level)}</h2>
              <p>Skor breadth dan capability, bukan tuduhan bahwa aplikasi berbahaya.</p>
            </div>
          </article>
          {[
            ['Total izin', inventory.summary.total, 'deklarasi unik'],
            ['Required', inventory.summary.required, 'aktif saat instalasi'],
            ['Optional', inventory.summary.optional, 'diminta kemudian'],
            ['Unknown', inventory.summary.unknown, 'perlu verifikasi manual'],
          ].map(([label, value, note]) => (
            <article className="mini-card" key={label}>
              <span>{label}</span>
              <strong>{value}</strong>
              <small>{note}</small>
            </article>
          ))}
        </section>

        {diff && <DiffPanel diff={diff} />}

        <section className="findings-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Evidence, bukan vonis</p>
              <h2>Setiap izin harus punya alasan.</h2>
            </div>
            <div className="filters" aria-label="Filter tingkat risiko">
              <button className={filter === 'all' ? 'active' : ''} onClick={() => setFilter('all')}>
                Semua
              </button>
              {levels.map((level) => (
                <button
                  key={level}
                  className={filter === level ? 'active' : ''}
                  onClick={() => setFilter(level)}
                >
                  {levelLabels[level]}
                </button>
              ))}
            </div>
          </div>
          <div className="finding-list">
            {visible.map((finding) => (
              <FindingCard finding={finding} key={finding.id} />
            ))}
            {!visible.length && <div className="empty">Tidak ada izin pada filter ini.</div>}
          </div>
        </section>

        <section className="method" id="metode">
          <p className="eyebrow">Batas interpretasi</p>
          <div>
            <h2>
              Deklarasi kemampuan
              <br />
              bukan bukti penyalahgunaan.
            </h2>
            <p>
              JejakIzin membaca file statis dan rule terbuka. Ia tidak menjalankan extension,
              memeriksa source code, membaca token, atau menilai reputasi vendor. Unknown permission
              sengaja tidak dianggap aman. Gunakan laporan sebagai pintu masuk code review dan
              percakapan consent.
            </p>
          </div>
        </section>
      </main>

      <footer>
        <span>JejakIzin v0.1 · local-first · MIT</span>
        <span>Chrome · OAuth · PBOM</span>
      </footer>
    </div>
  );
}
