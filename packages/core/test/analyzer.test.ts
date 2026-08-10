import { describe, expect, it } from 'vitest';
import {
  analyzeManifest,
  compareInventories,
  isAtLeast,
  type PermissionInventory,
} from '../src/index.js';

describe('permission analyzer', () => {
  it('scores broad Chrome access above user-triggered access', () => {
    const focused = analyzeManifest({
      manifest_version: 3,
      name: 'Focused',
      permissions: ['activeTab', 'storage'],
    });
    const broad = analyzeManifest({
      manifest_version: 3,
      name: 'Broad',
      permissions: ['cookies', 'debugger', 'nativeMessaging'],
      host_permissions: ['<all_urls>'],
    });
    expect(broad.summary.exposureScore).toBeGreaterThan(focused.summary.exposureScore);
    expect(broad.summary.level).toBe('critical');
    expect(focused.summary.level).toBe('low');
  });

  it('recognizes OAuth read and write scopes', () => {
    const inventory = analyzeManifest({
      name: 'Mail helper',
      scopes: [
        'openid',
        'https://www.googleapis.com/auth/gmail.readonly',
        'https://www.googleapis.com/auth/gmail.send',
      ],
    });
    expect(inventory.findings.find((item) => item.value.endsWith('gmail.send'))?.level).toBe(
      'high',
    );
    expect(inventory.findings.find((item) => item.value.endsWith('readonly'))?.level).toBe(
      'medium',
    );
  });

  it('reports unknown declarations without silently treating them as safe', () => {
    const inventory = analyzeManifest({
      manifest_version: 3,
      permissions: ['futurePower'],
    });
    expect(inventory.summary.unknown).toBe(1);
    expect(inventory.findings[0]?.known).toBe(false);
    expect(inventory.findings[0]?.level).toBe('medium');
  });

  it('does not inflate exposure when the same host appears twice', () => {
    const inventory = analyzeManifest({
      manifest_version: 3,
      host_permissions: ['https://example.com/*'],
      content_scripts: [{ matches: ['https://example.com/*'] }],
    });
    expect(inventory.summary.total).toBe(1);
    expect(inventory.findings[0]?.value).toBe('https://example.com/*');
    expect(inventory.findings[0]?.level).toBe('low');
  });

  it('diffs permission expansion between releases', () => {
    const baseline = analyzeManifest({
      manifest_version: 3,
      name: 'Extension',
      version: '1.0.0',
      permissions: ['activeTab'],
    });
    const current = analyzeManifest({
      manifest_version: 3,
      name: 'Extension',
      version: '2.0.0',
      permissions: ['activeTab', 'cookies'],
      host_permissions: ['<all_urls>'],
    });
    const diff = compareInventories(baseline, current);
    expect(diff.verdict).toBe('expanded');
    expect(diff.added.map((finding) => finding.value)).toContain('cookies');
    expect(diff.scoreDelta).toBeGreaterThan(0);
  });

  it('accepts self-declared PBOM documents', () => {
    const inventory = analyzeManifest({
      schema: 'jejakizin.pbom.v1',
      name: 'Agent',
      permissions: [
        {
          value: 'email.send',
          category: 'communications',
          level: 'high',
          reason: 'Mengirim email setelah approval.',
        },
      ],
    }) as PermissionInventory;
    expect(inventory.target.kind).toBe('pbom');
    expect(isAtLeast(inventory.summary.level, 'medium')).toBe(true);
  });

  it('rejects ambiguous JSON', () => {
    expect(() => analyzeManifest({ name: 'Unknown' })).toThrow('Format tidak dikenali');
  });

  it('rejects malformed permission arrays at the manifest boundary', () => {
    expect(() =>
      analyzeManifest({
        manifest_version: 3,
        host_permissions: ['https://example.com/*', 42],
      }),
    ).toThrow('host_permissions');
  });
});
