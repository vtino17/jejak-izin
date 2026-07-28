import { execFileSync, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const cli = resolve(import.meta.dirname, '../dist/index.js');
const sample = resolve(import.meta.dirname, '../../../samples/chrome-focused.json');
const risky = resolve(import.meta.dirname, '../../../samples/chrome-risky.json');

describe('CLI', () => {
  it('prints a human-readable report', () => {
    const output = execFileSync(process.execPath, [cli, 'scan', sample], { encoding: 'utf8' });
    expect(output).toContain('exposure');
    expect(output).toContain('activeTab');
  });

  it('uses a non-zero exit code when policy threshold is reached', () => {
    const result = spawnSync(process.execPath, [cli, 'scan', risky, '--fail-on', 'high'], {
      encoding: 'utf8',
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Policy gagal');
  });

  it('emits machine-readable diffs', () => {
    const output = execFileSync(process.execPath, [cli, 'diff', sample, risky, '--json'], {
      encoding: 'utf8',
    });
    expect(JSON.parse(output)).toMatchObject({ schema: 'jejakizin.diff.v1', verdict: 'expanded' });
  });
});
