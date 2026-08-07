import { chromeRules, levelRank, levelWeight, oauthRule } from './rules.js';
import type {
  InventoryDiff,
  ManifestKind,
  PbomDocument,
  PermissionFinding,
  PermissionInventory,
  PermissionSource,
  RiskLevel,
} from './types.js';

const clamp = (value: number) => Math.max(0, Math.min(100, Math.round(value)));
const levelFloor: Record<RiskLevel, number> = {
  info: 0,
  low: 8,
  medium: 26,
  high: 51,
  critical: 76,
};
const bySeverity = (a: PermissionFinding, b: PermissionFinding) =>
  levelRank[b.level] - levelRank[a.level] || b.score - a.score || a.value.localeCompare(b.value);

function scoreLevel(score: number): RiskLevel {
  if (score >= 76) return 'critical';
  if (score >= 51) return 'high';
  if (score >= 26) return 'medium';
  if (score >= 8) return 'low';
  return 'info';
}

function unknownFinding(value: string, source: PermissionSource): PermissionFinding {
  return {
    id: `${source}:${value}`,
    value,
    source,
    category: 'unknown',
    level: 'medium',
    score: 7,
    title: 'Izin belum dikenal',
    reason: 'Rule set belum memiliki penjelasan khusus untuk deklarasi ini.',
    recommendation: 'Periksa dokumentasi vendor dan tambahkan rule dengan sumber resmi.',
    known: false,
  };
}

function chromeFinding(value: string, source: PermissionSource): PermissionFinding {
  const rule = chromeRules[value];
  if (!rule) return unknownFinding(value, source);
  const optionalDiscount = source === 'optional' ? 0.65 : 1;
  return {
    ...rule,
    id: `${source}:${value}`,
    value,
    source,
    score: Math.round(rule.score * optionalDiscount),
    known: true,
  };
}

function hostFinding(value: string, source: PermissionSource): PermissionFinding {
  const allHosts = value === '<all_urls>' || value === '*://*/*';
  const hostPattern = value.replace(/^[^:]+:\/\//, '').split('/')[0] ?? '';
  const wildcard = value.startsWith('*://') || hostPattern.includes('*');
  const secure = value.startsWith('https://');
  const level: RiskLevel = allHosts ? 'critical' : wildcard ? 'high' : secure ? 'low' : 'medium';
  const score = allHosts ? 30 : wildcard ? 18 : secure ? 5 : 9;
  return {
    id: `${source}:${value}`,
    value,
    source,
    category: 'network',
    level,
    score: source === 'optional' ? Math.round(score * 0.65) : score,
    title: allHosts ? 'Akses ke semua situs' : wildcard ? 'Akses host berpola luas' : 'Akses host',
    reason: allHosts
      ? 'Extension dapat berjalan pada seluruh origin yang didukung browser.'
      : `Extension meminta akses ke ${value}.`,
    recommendation: allHosts
      ? 'Ganti dengan activeTab atau daftar origin minimum.'
      : 'Pastikan origin ini dibutuhkan dan pindahkan ke optional_host_permissions bila kondisional.',
    known: true,
  };
}

function oauthFinding(value: string, source: PermissionSource): PermissionFinding {
  const rule = oauthRule(value);
  if (!rule) return unknownFinding(value, source);
  return { ...rule, id: `${source}:${value}`, value, source, known: true };
}

function summarize(
  target: PermissionInventory['target'],
  findings: PermissionFinding[],
  notes: string[],
): PermissionInventory {
  const uniqueByValue = new Map<string, PermissionFinding>();
  findings.forEach((finding) => {
    const existing = uniqueByValue.get(finding.value);
    if (!existing || finding.score > existing.score) uniqueByValue.set(finding.value, finding);
  });
  const unique = [...uniqueByValue.values()].sort(bySeverity);
  const top = unique.slice(0, 6);
  const breadth = Math.max(0, new Set(unique.map((finding) => finding.category)).size - 1) * 2;
  const unknownPenalty = unique.filter((finding) => !finding.known).length * 2;
  const highestLevel = unique.reduce<RiskLevel>(
    (highest, finding) => (levelRank[finding.level] > levelRank[highest] ? finding.level : highest),
    'info',
  );
  const exposureScore = clamp(
    Math.max(
      levelFloor[highestLevel],
      top.reduce((sum, finding) => sum + finding.score, 0) + breadth + unknownPenalty,
    ),
  );
  return {
    schema: 'jejakizin.inventory.v1',
    generatedAt: new Date().toISOString(),
    target,
    summary: {
      exposureScore,
      level: scoreLevel(exposureScore),
      total: unique.length,
      required: unique.filter((finding) => finding.source !== 'optional').length,
      optional: unique.filter((finding) => finding.source === 'optional').length,
      unknown: unique.filter((finding) => !finding.known).length,
      categories: new Set(unique.map((finding) => finding.category)).size,
    },
    findings: unique,
    unknowns: unique.filter((finding) => !finding.known).map((finding) => finding.value),
    notes,
  };
}

type ChromeManifest = {
  manifest_version: number;
  name?: string;
  version?: string;
  permissions?: string[];
  optional_permissions?: string[];
  host_permissions?: string[];
  optional_host_permissions?: string[];
  content_scripts?: Array<{ matches?: string[] }>;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const isText = (value: unknown): value is string =>
  typeof value === 'string' && value.trim().length > 0;

function assertStringArray(value: unknown, path: string): asserts value is string[] {
  if (!Array.isArray(value) || !value.every(isText)) {
    throw new Error(`Invalid manifest field "${path}": expected an array of non-empty strings.`);
  }
}

function validateChromeManifest(manifest: Record<string, unknown>): void {
  if (!Number.isSafeInteger(manifest.manifest_version) || Number(manifest.manifest_version) < 1) {
    throw new Error('Invalid manifest field "manifest_version": expected a positive integer.');
  }
  for (const field of [
    'permissions',
    'optional_permissions',
    'host_permissions',
    'optional_host_permissions',
  ]) {
    if (manifest[field] !== undefined) assertStringArray(manifest[field], field);
  }
  if (manifest.content_scripts !== undefined) {
    if (!Array.isArray(manifest.content_scripts)) {
      throw new Error('Invalid manifest field "content_scripts": expected an array.');
    }
    manifest.content_scripts.forEach((script, index) => {
      if (!isRecord(script)) {
        throw new Error(`Invalid manifest field "content_scripts[${index}]": expected an object.`);
      }
      if (script.matches !== undefined)
        assertStringArray(script.matches, `content_scripts[${index}].matches`);
    });
  }
}

function validateCommonMetadata(input: Record<string, unknown>): void {
  for (const field of ['name', 'version']) {
    if (input[field] !== undefined && !isText(input[field])) {
      throw new Error(`Invalid manifest field "${field}": expected a non-empty string.`);
    }
  }
}

function validatePbom(document: Record<string, unknown>): void {
  if (!isText(document.name))
    throw new Error('Invalid manifest field "name": expected a non-empty string.');
  if (!Array.isArray(document.permissions)) {
    throw new Error('Invalid manifest field "permissions": expected an array.');
  }
  const sources = new Set(['required', 'optional', 'host', 'content-script', 'declared']);
  const categories = new Set([
    'identity',
    'browsing',
    'communications',
    'files',
    'system',
    'network',
    'automation',
    'storage',
    'unknown',
  ]);
  (document.permissions as unknown[]).forEach((permission, index) => {
    if (!isRecord(permission) || !isText(permission.value)) {
      throw new Error(
        `Invalid manifest field "permissions[${index}].value": expected a non-empty string.`,
      );
    }
    if (
      permission.level !== undefined &&
      !Object.prototype.hasOwnProperty.call(levelRank, String(permission.level))
    ) {
      throw new Error(`Invalid manifest field "permissions[${index}].level": unknown risk level.`);
    }
    if (permission.source !== undefined && !sources.has(String(permission.source))) {
      throw new Error(
        `Invalid manifest field "permissions[${index}].source": unknown permission source.`,
      );
    }
    if (permission.category !== undefined && !categories.has(String(permission.category))) {
      throw new Error(`Invalid manifest field "permissions[${index}].category": unknown category.`);
    }
    if (permission.reason !== undefined && !isText(permission.reason)) {
      throw new Error(
        `Invalid manifest field "permissions[${index}].reason": expected non-empty text.`,
      );
    }
    if (permission.optional !== undefined && typeof permission.optional !== 'boolean') {
      throw new Error(`Invalid manifest field "permissions[${index}].optional": expected boolean.`);
    }
  });
}

export function analyzeChromeManifest(manifest: ChromeManifest): PermissionInventory {
  const findings = [
    ...(manifest.permissions ?? []).map((value) => chromeFinding(value, 'required')),
    ...(manifest.optional_permissions ?? []).map((value) => chromeFinding(value, 'optional')),
    ...(manifest.host_permissions ?? []).map((value) => hostFinding(value, 'host')),
    ...(manifest.optional_host_permissions ?? []).map((value) => hostFinding(value, 'optional')),
    ...(manifest.content_scripts ?? []).flatMap((script) =>
      (script.matches ?? []).map((value) => hostFinding(value, 'content-script')),
    ),
  ];
  return summarize(
    {
      name: manifest.name ?? 'Chrome extension',
      ...(manifest.version ? { version: manifest.version } : {}),
      kind: 'chrome-extension',
    },
    findings,
    [
      `Manifest V${manifest.manifest_version} dianalisis secara statis.`,
      'Hasil menunjukkan kemampuan yang dideklarasikan, bukan bukti perilaku runtime.',
    ],
  );
}

type OAuthInput = {
  name?: string;
  version?: string;
  scopes: string[] | string;
  optional_scopes?: string[];
};

export function analyzeOAuthManifest(input: OAuthInput): PermissionInventory {
  const scopes = Array.isArray(input.scopes)
    ? input.scopes
    : input.scopes.split(/\s+/).filter(Boolean);
  const findings = [
    ...scopes.map((value) => oauthFinding(value, 'required')),
    ...(input.optional_scopes ?? []).map((value) => oauthFinding(value, 'optional')),
  ];
  return summarize(
    {
      name: input.name ?? 'OAuth application',
      ...(input.version ? { version: input.version } : {}),
      kind: 'oauth',
    },
    findings,
    [
      'Scope provider dapat berubah; unknown scope harus diperiksa pada dokumentasi resmi.',
      'Nilai risiko menilai breadth dan kemampuan, bukan kualitas implementasi OAuth.',
    ],
  );
}

export function analyzePbom(document: PbomDocument): PermissionInventory {
  const findings = document.permissions.map((permission) => {
    const source = permission.source ?? (permission.optional ? 'optional' : 'declared');
    const level = permission.level ?? 'medium';
    return {
      id: `${source}:${permission.value}`,
      value: permission.value,
      source,
      category: permission.category ?? 'unknown',
      level,
      score: levelWeight[level],
      title: 'Kemampuan PBOM',
      reason: permission.reason ?? 'Kemampuan dideklarasikan oleh pembuat manifest.',
      recommendation: 'Validasi deklarasi terhadap implementasi dan dokumentasi pengguna.',
      known: Boolean(permission.level && permission.category),
    } satisfies PermissionFinding;
  });
  return summarize(
    {
      name: document.name,
      ...(document.version ? { version: document.version } : {}),
      kind: 'pbom',
    },
    findings,
    ['PBOM bersifat self-declared dan sebaiknya diverifikasi pada code review.'],
  );
}

export function analyzeManifest(value: unknown): PermissionInventory {
  if (!value || typeof value !== 'object') throw new Error('Manifest harus berupa object JSON.');
  const input = value as Record<string, unknown>;
  if (typeof input.manifest_version === 'number') {
    validateCommonMetadata(input);
    validateChromeManifest(input);
    return analyzeChromeManifest(input as unknown as ChromeManifest);
  }
  if (input.schema === 'jejakizin.pbom.v1' && Array.isArray(input.permissions)) {
    validateCommonMetadata(input);
    validatePbom(input);
    return analyzePbom(input as unknown as PbomDocument);
  }
  if (Array.isArray(input.scopes) || typeof input.scopes === 'string') {
    validateCommonMetadata(input);
    if (Array.isArray(input.scopes)) assertStringArray(input.scopes, 'scopes');
    else if (!isText(input.scopes))
      throw new Error('Invalid manifest field "scopes": expected non-empty scope text.');
    if (input.optional_scopes !== undefined)
      assertStringArray(input.optional_scopes, 'optional_scopes');
    return analyzeOAuthManifest(input as unknown as OAuthInput);
  }
  throw new Error('Format tidak dikenali. Gunakan Chrome manifest, OAuth scopes, atau PBOM v1.');
}

export function compareInventories(
  baseline: PermissionInventory,
  current: PermissionInventory,
): InventoryDiff {
  const baselineMap = new Map(baseline.findings.map((finding) => [finding.value, finding]));
  const currentMap = new Map(current.findings.map((finding) => [finding.value, finding]));
  const added = current.findings.filter((finding) => !baselineMap.has(finding.value));
  const removed = baseline.findings.filter((finding) => !currentMap.has(finding.value));
  const escalations = current.findings.flatMap((finding) => {
    const previous = baselineMap.get(finding.value);
    return previous && levelRank[finding.level] > levelRank[previous.level]
      ? [{ value: finding.value, from: previous.level, to: finding.level }]
      : [];
  });
  const scoreDelta = current.summary.exposureScore - baseline.summary.exposureScore;
  return {
    schema: 'jejakizin.diff.v1',
    baseline: baseline.target,
    current: current.target,
    scoreDelta,
    added,
    removed,
    escalations,
    verdict:
      scoreDelta > 0 || added.some((finding) => levelRank[finding.level] >= 3)
        ? 'expanded'
        : scoreDelta < 0
          ? 'reduced'
          : 'unchanged',
  };
}

export function isAtLeast(level: RiskLevel, threshold: RiskLevel): boolean {
  return levelRank[level] >= levelRank[threshold];
}

export function manifestKindLabel(kind: ManifestKind): string {
  return {
    'chrome-extension': 'Chrome extension',
    oauth: 'OAuth',
    pbom: 'Permission BOM',
  }[kind];
}
