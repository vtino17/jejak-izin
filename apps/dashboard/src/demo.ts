export const focusedManifest = {
  manifest_version: 3,
  name: 'Catatan Fokus',
  version: '1.2.0',
  description: 'Menyimpan catatan dari tab aktif setelah klik pengguna.',
  permissions: ['activeTab', 'storage', 'scripting'],
  optional_host_permissions: ['https://docs.example.com/*'],
};

export const expandedManifest = {
  manifest_version: 3,
  name: 'Catatan Fokus',
  version: '2.0.0',
  permissions: ['activeTab', 'storage', 'scripting', 'cookies', 'history', 'nativeMessaging'],
  host_permissions: ['<all_urls>'],
};
