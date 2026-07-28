import type { PermissionFinding, RiskLevel } from './types.js';

export type PermissionRule = Omit<PermissionFinding, 'id' | 'value' | 'source' | 'known'>;

export const levelRank: Record<RiskLevel, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const levelWeight: Record<RiskLevel, number> = {
  info: 0,
  low: 4,
  medium: 10,
  high: 19,
  critical: 30,
};

export const chromeRules: Record<string, PermissionRule> = {
  activeTab: {
    category: 'browsing',
    level: 'low',
    score: 4,
    title: 'Akses tab setelah gestur',
    reason: 'Memberi akses sementara ke tab aktif setelah tindakan pengguna.',
    recommendation:
      'Lebih baik daripada host permission permanen bila akses hanya dibutuhkan sesaat.',
  },
  storage: {
    category: 'storage',
    level: 'low',
    score: 3,
    title: 'Penyimpanan extension',
    reason: 'Dapat menyimpan data pada area storage milik extension.',
    recommendation: 'Dokumentasikan data, retensi, dan tombol penghapusan.',
  },
  alarms: {
    category: 'automation',
    level: 'info',
    score: 1,
    title: 'Penjadwalan lokal',
    reason: 'Dapat menjadwalkan event agar extension aktif pada waktu tertentu.',
    recommendation: 'Batasi frekuensi dan jelaskan pekerjaan berkala yang dijalankan.',
  },
  contextMenus: {
    category: 'automation',
    level: 'low',
    score: 3,
    title: 'Menu konteks',
    reason: 'Dapat menambahkan tindakan pada menu klik kanan browser.',
    recommendation: 'Jaga label tindakan eksplisit dan hanya proses pilihan pengguna.',
  },
  notifications: {
    category: 'system',
    level: 'low',
    score: 4,
    title: 'Notifikasi sistem',
    reason: 'Dapat menampilkan notifikasi di luar halaman web.',
    recommendation: 'Berikan kontrol opt-out dan hindari pola notifikasi manipulatif.',
  },
  scripting: {
    category: 'automation',
    level: 'medium',
    score: 9,
    title: 'Injeksi script',
    reason: 'Dapat mengeksekusi JavaScript atau CSS pada tab yang telah diberi akses.',
    recommendation: 'Gabungkan dengan activeTab dan hindari host permission luas.',
  },
  tabs: {
    category: 'browsing',
    level: 'medium',
    score: 10,
    title: 'Metadata tab',
    reason: 'Dapat mengakses informasi sensitif tentang tab sesuai host access yang tersedia.',
    recommendation: 'Gunakan activeTab bila fitur hanya berjalan setelah klik pengguna.',
  },
  webNavigation: {
    category: 'browsing',
    level: 'medium',
    score: 10,
    title: 'Peristiwa navigasi',
    reason: 'Dapat mengamati status navigasi untuk tab pada cakupan yang tersedia.',
    recommendation: 'Batasi pemrosesan dan jangan membangun riwayat yang tidak diperlukan.',
  },
  declarativeNetRequest: {
    category: 'network',
    level: 'medium',
    score: 10,
    title: 'Aturan request deklaratif',
    reason: 'Dapat memblokir atau mengubah request sesuai ruleset extension.',
    recommendation: 'Publikasikan ruleset dan batasi host yang dipengaruhi.',
  },
  downloads: {
    category: 'files',
    level: 'medium',
    score: 8,
    title: 'Mengelola unduhan',
    reason: 'Dapat memulai dan memantau file yang diunduh browser.',
    recommendation:
      'Gunakan downloads.open atau downloads.shelf hanya bila benar-benar diperlukan.',
  },
  clipboardRead: {
    category: 'system',
    level: 'high',
    score: 18,
    title: 'Membaca clipboard',
    reason: 'Clipboard dapat memuat password, token, alamat, atau konten pribadi.',
    recommendation: 'Gunakan Clipboard API setelah gestur dan jelaskan kapan pembacaan terjadi.',
  },
  geolocation: {
    category: 'identity',
    level: 'high',
    score: 18,
    title: 'Lokasi geografis',
    reason: 'Lokasi dapat mengungkap rumah, tempat kerja, dan pola aktivitas.',
    recommendation: 'Minta tepat saat fitur digunakan dan hindari retensi koordinat mentah.',
  },
  bookmarks: {
    category: 'browsing',
    level: 'high',
    score: 18,
    title: 'Bookmark browser',
    reason: 'Dapat membaca dan mengubah koleksi bookmark pengguna.',
    recommendation: 'Pisahkan kemampuan baca dan perubahan dengan konfirmasi eksplisit.',
  },
  browsingData: {
    category: 'browsing',
    level: 'high',
    score: 20,
    title: 'Menghapus data browsing',
    reason: 'Dapat menghapus cache, cookie, history, atau data browser lain.',
    recommendation: 'Tampilkan preview kategori dan rentang waktu sebelum penghapusan.',
  },
  contentSettings: {
    category: 'system',
    level: 'high',
    score: 20,
    title: 'Mengubah pengaturan konten',
    reason: 'Dapat mengubah aturan browser untuk cookie, JavaScript, lokasi, kamera, dan lainnya.',
    recommendation: 'Batasi perubahan per-origin dan sediakan rollback yang jelas.',
  },
  cookies: {
    category: 'identity',
    level: 'high',
    score: 20,
    title: 'Akses cookie',
    reason: 'Cookie dapat mengandung identifier sesi dan data autentikasi.',
    recommendation: 'Batasi host permission dan jangan menyimpan nilai cookie.',
  },
  history: {
    category: 'browsing',
    level: 'high',
    score: 20,
    title: 'Riwayat browsing',
    reason: 'Membuka pola kunjungan dan minat sensitif pengguna.',
    recommendation: 'Pertimbangkan input manual atau pemrosesan agregat dengan retensi minimum.',
  },
  management: {
    category: 'system',
    level: 'high',
    score: 21,
    title: 'Mengelola extension',
    reason: 'Dapat melihat, menonaktifkan, atau menghapus extension lain.',
    recommendation: 'Pisahkan fitur audit dari tindakan perubahan dan minta konfirmasi eksplisit.',
  },
  webRequest: {
    category: 'network',
    level: 'high',
    score: 21,
    title: 'Mengamati request web',
    reason: 'Dapat mengamati metadata lalu lintas pada host yang diizinkan.',
    recommendation:
      'Batasi host dan gunakan declarativeNetRequest jika kebutuhan hanya pemblokiran.',
  },
  nativeMessaging: {
    category: 'system',
    level: 'critical',
    score: 30,
    title: 'Komunikasi dengan aplikasi native',
    reason: 'Membuka jembatan dari browser ke program pada sistem operasi.',
    recommendation:
      'Audit aplikasi host, protokol pesan, allowlist origin, dan signature distribusi.',
  },
  debugger: {
    category: 'system',
    level: 'critical',
    score: 32,
    title: 'Chrome DevTools Protocol',
    reason: 'Dapat mengontrol dan menginspeksi target browser melalui protokol debugging.',
    recommendation: 'Hindari kecuali inti produk memang alat developer dan tampilkan warning kuat.',
  },
};

const oauthExactRules: Record<string, PermissionRule> = {
  openid: {
    category: 'identity',
    level: 'low',
    score: 2,
    title: 'Identitas OpenID',
    reason: 'Menghubungkan pengguna dengan identifier akun.',
    recommendation: 'Minta bersama scope profil minimum yang benar-benar digunakan.',
  },
  profile: {
    category: 'identity',
    level: 'low',
    score: 3,
    title: 'Profil dasar',
    reason: 'Membaca informasi profil yang tersedia bagi aplikasi.',
    recommendation: 'Hindari bila aplikasi tidak menampilkan identitas pengguna.',
  },
  email: {
    category: 'identity',
    level: 'low',
    score: 4,
    title: 'Alamat email utama',
    reason: 'Membaca alamat email akun.',
    recommendation: 'Jelaskan apakah email dipakai untuk login, notifikasi, atau pencocokan akun.',
  },
  repo: {
    category: 'files',
    level: 'critical',
    score: 30,
    title: 'Akses penuh repository GitHub',
    reason: 'Mencakup repository publik dan privat serta kemampuan tulis yang luas.',
    recommendation: 'Gunakan GitHub App dengan izin granular dan akses repository terpilih.',
  },
  gist: {
    category: 'files',
    level: 'high',
    score: 17,
    title: 'Mengelola Gist',
    reason: 'Dapat membuat dan mengubah Gist milik pengguna.',
    recommendation: 'Minta hanya jika fitur utama benar-benar bekerja dengan Gist.',
  },
  'user:email': {
    category: 'identity',
    level: 'medium',
    score: 7,
    title: 'Email GitHub privat',
    reason: 'Membaca alamat email pengguna, termasuk yang tidak dipublikasikan.',
    recommendation: 'Gunakan scope tanpa izin bila profil publik sudah cukup.',
  },
};

export function oauthRule(scope: string): PermissionRule | undefined {
  if (oauthExactRules[scope]) return oauthExactRules[scope];
  const normalized = scope.toLowerCase();
  const readonly = normalized.includes('readonly') || normalized.endsWith('.read');
  const destructive =
    normalized.includes('delete') ||
    normalized.includes('modify') ||
    normalized.includes('admin') ||
    normalized.includes('full');
  const communications =
    normalized.includes('gmail') || normalized.includes('mail') || normalized.includes('calendar');
  const files =
    normalized.includes('drive') || normalized.includes('document') || normalized.includes('repo');

  if (normalized.includes('cloud-platform') || normalized === 'https://mail.google.com/') {
    return {
      category: communications ? 'communications' : 'system',
      level: 'critical',
      score: 30,
      title: 'Scope layanan sangat luas',
      reason: 'Scope memberi akses baca/tulis luas pada data atau konfigurasi layanan.',
      recommendation: 'Ganti dengan scope granular dan read-only bila tersedia.',
    };
  }
  if (destructive || normalized.includes('.send') || normalized.endsWith('/auth/drive')) {
    return {
      category: communications ? 'communications' : files ? 'files' : 'system',
      level: 'high',
      score: 19,
      title: 'Scope dengan kemampuan tulis',
      reason: 'Nama scope menunjukkan kemampuan mengubah, mengirim, atau menghapus data.',
      recommendation: 'Pisahkan alur baca dan tulis, lalu minta scope ini tepat sebelum digunakan.',
    };
  }
  if (readonly) {
    return {
      category: communications ? 'communications' : files ? 'files' : 'identity',
      level: 'medium',
      score: 9,
      title: 'Scope baca data pengguna',
      reason: 'Scope read-only tetap dapat membuka data pribadi dalam jumlah besar.',
      recommendation: 'Batasi dataset, retensi, dan jelaskan alasan akses pada consent screen.',
    };
  }
  return undefined;
}
