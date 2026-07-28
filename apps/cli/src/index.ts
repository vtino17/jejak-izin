#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import {
  analyzeManifest,
  compareInventories,
  isAtLeast,
  manifestKindLabel,
  type PermissionInventory,
  type RiskLevel,
} from '@jejak-izin/core';

const levels = new Set<RiskLevel>(['info', 'low', 'medium', 'high', 'critical']);

function usage(): never {
  console.error(`JejakIzin — permission observatory

Usage:
  jejak-izin scan <manifest.json> [--json] [--output report.json] [--fail-on high]
  jejak-izin diff <baseline.json> <current.json> [--json] [--fail-on high]

Input supports Chrome Manifest V3, OAuth scope documents, and jejakizin.pbom.v1.`);
  process.exit(2);
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as unknown;
  } catch (error) {
    throw new Error(
      `Tidak dapat membaca ${path}: ${error instanceof Error ? error.message : 'invalid JSON'}`,
    );
  }
}

function option(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function threshold(): RiskLevel | undefined {
  const value = option('--fail-on');
  if (!value) return undefined;
  if (!levels.has(value as RiskLevel)) {
    throw new Error('--fail-on harus info, low, medium, high, atau critical.');
  }
  return value as RiskLevel;
}

function renderInventory(inventory: PermissionInventory): string {
  const lines = [
    `${inventory.target.name}${inventory.target.version ? ` v${inventory.target.version}` : ''}`,
    `${manifestKindLabel(inventory.target.kind)} · exposure ${inventory.summary.exposureScore}/100 · ${inventory.summary.level.toUpperCase()}`,
    `${inventory.summary.total} izin · ${inventory.summary.optional} optional · ${inventory.summary.unknown} unknown`,
    '',
  ];
  inventory.findings.forEach((finding) => {
    lines.push(
      `[${finding.level.toUpperCase().padEnd(8)}] ${finding.value}`,
      `           ${finding.title} — ${finding.reason}`,
    );
  });
  return lines.join('\n');
}

function maybeFail(inventory: PermissionInventory, failOn?: RiskLevel) {
  if (failOn && isAtLeast(inventory.summary.level, failOn)) {
    console.error(`\nPolicy gagal: level ${inventory.summary.level} mencapai ambang ${failOn}.`);
    process.exitCode = 1;
  }
}

function runScan(path: string) {
  const inventory = analyzeManifest(readJson(path));
  const json = JSON.stringify(inventory, null, 2);
  const output = option('--output');
  if (output) writeFileSync(output, `${json}\n`, { mode: 0o600 });
  console.log(process.argv.includes('--json') ? json : renderInventory(inventory));
  maybeFail(inventory, threshold());
}

function runDiff(baselinePath: string, currentPath: string) {
  const baseline = analyzeManifest(readJson(baselinePath));
  const current = analyzeManifest(readJson(currentPath));
  const diff = compareInventories(baseline, current);
  if (process.argv.includes('--json')) {
    console.log(JSON.stringify(diff, null, 2));
  } else {
    console.log(
      `${baseline.target.name} → ${current.target.name}`,
      `\nVerdict: ${diff.verdict.toUpperCase()} · score ${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta}`,
      `\nAdded: ${diff.added.map((finding) => finding.value).join(', ') || '—'}`,
      `\nRemoved: ${diff.removed.map((finding) => finding.value).join(', ') || '—'}`,
    );
  }
  maybeFail(current, threshold());
}

export function main() {
  try {
    const [, , command, ...args] = process.argv;
    if (command === 'scan' && args[0]) return runScan(args[0]);
    if (command === 'diff' && args[0] && args[1]) return runDiff(args[0], args[1]);
    return usage();
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Operasi gagal.');
    process.exitCode = 2;
  }
}

main();
