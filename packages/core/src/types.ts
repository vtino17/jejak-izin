export type ManifestKind = 'chrome-extension' | 'oauth' | 'pbom';
export type RiskLevel = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type PermissionSource = 'required' | 'optional' | 'host' | 'content-script' | 'declared';

export type PermissionFinding = {
  id: string;
  value: string;
  source: PermissionSource;
  category:
    | 'identity'
    | 'browsing'
    | 'communications'
    | 'files'
    | 'system'
    | 'network'
    | 'automation'
    | 'storage'
    | 'unknown';
  level: RiskLevel;
  score: number;
  title: string;
  reason: string;
  recommendation: string;
  known: boolean;
};

export type PermissionInventory = {
  schema: 'jejakizin.inventory.v1';
  generatedAt: string;
  target: {
    name: string;
    version?: string;
    kind: ManifestKind;
  };
  summary: {
    exposureScore: number;
    level: RiskLevel;
    total: number;
    required: number;
    optional: number;
    unknown: number;
    categories: number;
  };
  findings: PermissionFinding[];
  unknowns: string[];
  notes: string[];
};

export type InventoryDiff = {
  schema: 'jejakizin.diff.v1';
  baseline: Pick<PermissionInventory['target'], 'name' | 'version'>;
  current: Pick<PermissionInventory['target'], 'name' | 'version'>;
  scoreDelta: number;
  added: PermissionFinding[];
  removed: PermissionFinding[];
  escalations: Array<{
    value: string;
    from: RiskLevel;
    to: RiskLevel;
  }>;
  verdict: 'reduced' | 'unchanged' | 'expanded';
};

export type PbomDocument = {
  schema: 'jejakizin.pbom.v1';
  name: string;
  version?: string;
  permissions: Array<{
    value: string;
    source?: PermissionSource;
    category?: PermissionFinding['category'];
    level?: RiskLevel;
    reason?: string;
    optional?: boolean;
  }>;
};
