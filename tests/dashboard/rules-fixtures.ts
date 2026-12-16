/**
 * Hand-written fixtures for the Rules page: the SHAPES of the console's DetectionRules.readRecords records (seen live
 * 2026-12), of the Public API's getCustomRulesList items (documented), of UnifiedIncidents records and of EDR alerts
 * carrying userDetectionRuleId / userDetectionDetails / userDetectionRules (field names from the console's scripts).
 * Every value is invented (example.com / example.test, made-up ids).
 */
import type { RulesLaneConsole } from '../../src/dashboard/rules-sync.js';

export const RULE_BASIC_ID = 'a1a1a1a1a1a1a1a1a1a1a1a1';
export const RULE_YARA_ID = 'b2b2b2b2b2b2b2b2b2b2b2b2';
export const RULE_OFF_ID = 'c3c3c3c3c3c3c3c3c3c3c3c3';
export const RULE_GONE_ID = 'd4d4d4d4d4d4d4d4d4d4d4d4';

export const CONSOLE_BASIC = {
  _id: RULE_BASIC_ID,
  companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5',
  name: 'Script written to a scripts-share folder',
  details: 'Example rule: a .vbs file written under \\scripts-share\\',
  created: '2026-11-02T09:15:00',
  lastModified: '2026-12-03T11:34:05',
  matchingCriteriaModifiedOn: '2026-12-03T11:34:05',
  status: 1,
  type: 0,
  ruleType: 0,
  severity: 3,
  tags: [],
  owner: { id: 'f6f6f6f6f6f6f6f6f6f6f6f6', name: 'rule.author@example.com' },
  canEdit: true,
  canScan: false,
  generateRca: true,
  enableAutomaticActions: true,
  automaticActions: [{ type: 1, enabled: false }, { type: 2, enabled: true }, { type: 3, enabled: false }],
  targets: { companies: [{ _id: 'e5e5e5e5e5e5e5e5e5e5e5e5', name: 'Example Company' }], companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5', emptyTarget: false },
  query: {
    type: 'file',
    edrql: "File.FullPathName:'''*\\\\scripts-share\\\\*''' AND File.Name:'''*.vbs*''' AND (File.Operation:'''write''' OR File.Operation:'''create''')",
    rules: [
      { field: 'File.FullPathName', relation: 'contains', value: ['\\scripts-share\\'] },
      { field: 'File.Name', relation: 'contains', value: ['.vbs'], operator: 'AND' },
      { field: 'File.Operation', relation: 'any', value: ['write', 'create', 'rename', 'copy'] },
    ],
  },
};

export const CONSOLE_YARA = {
  _id: RULE_YARA_ID,
  companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5',
  name: 'Example YARA marker',
  details: '',
  created: '2026-10-20T08:00:00',
  lastModified: '2026-10-21T16:45:10',
  matchingCriteriaModifiedOn: '2026-10-21T16:45:10',
  status: 1,
  type: 1,
  ruleType: 0,
  severity: 2,
  tags: ['YARA'],
  owner: { id: 'f6f6f6f6f6f6f6f6f6f6f6f6', name: 'rule.author@example.com' },
  canEdit: true,
  canScan: true,
  generateRca: false,
  enableAutomaticActions: false,
  automaticActions: [{ type: 1, enabled: false }],
  targets: { companies: [{ _id: 'e5e5e5e5e5e5e5e5e5e5e5e5', name: 'Example Company' }], companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5', emptyTarget: false, endpointTags: [{ tagId: '7a0000000000000000000001', companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5' }] },
  query: { yara: 'rule Example_Marker\r\n{\r\n meta:\r\n  author = "example"\r\n  description = "<test> & marker"\r\n strings:\r\n  $a = "EXAMPLE-MARKER"\r\n condition:\r\n  $a\r\n}' },
};

export const CONSOLE_OFF = {
  ...CONSOLE_BASIC, _id: RULE_OFF_ID, name: 'Disabled process rule', status: 0, severity: 1, details: null,
  query: { type: 'process', edrql: '', rules: [{ field: 'Process.Name', relation: 'is', value: ['example.exe'] }] },
};

export const PUBLIC_API_ITEM = {
  id: RULE_BASIC_ID,
  name: 'Script written to a scripts-share folder',
  owner: 'rule.author',
  description: 'Example rule (Public API shape)',
  companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5',
  tags: ['example'],
  type: 1,
  subtype: 0,
  settings: {
    status: 1,
    severity: 3,
    target: 'file',
    criteriaList: [{ field: 'File.Name', relation: 'contains', value: '.vbs' }],
    filters: [{ field: 'detection', value: 'Example alert name' }],
    enableAutomaticActions: true,
    automaticActions: [{ type: 6, enabled: true, settings: { includeParent: false, includeChildren: true } }],
  },
  targets: { companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5' },
};

export const PUBLIC_API_ADVANCED = {
  id: 'abababababababababababab', name: 'Advanced example', owner: 'rule.author', description: '', companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5', tags: [],
  type: 1, subtype: 2, settings: { status: 0, severity: 2, advancedQuery: 'process where name == "example.exe"', enableAutomaticActions: false, automaticActions: [] },
  targets: { companies: [{ _id: 'e5e5e5e5e5e5e5e5e5e5e5e5', name: 'Example Company' }] },
};

/** base64 of the matched criteria JSON, as the console's alert panel decodes it (JSON.parse(atob(v))). */
export function criteria64(o: unknown): string {
  return Buffer.from(JSON.stringify(o), 'utf8').toString('base64');
}

export const MATCHED = { type: 'file', rules: [{ field: 'File.Name', relation: 'contains', value: ['.vbs'] }], detection: null };

/** Console time ("YYYY-MM-DDTHH:mm:ss", no offset) of ms. */
export function ct(ms: number): string {
  return new Date(ms).toISOString().slice(0, 19);
}

export function incident(n: number, updatedMs: number, over: Record<string, unknown> = {}) {
  const id = `9${String(n).padStart(23, '0')}`;
  return {
    _id: id, number: 1000 + n, status: 1, priority: 2, score: 40 + n, type: 2,
    created: ct(updatedMs - 3_600_000), lastUpdated: ct(updatedMs),
    assignedUser: { id: null, companyId: null }, company: { _id: 'e5e5e5e5e5e5e5e5e5e5e5e5', name: 'Example Company' },
    specifics: { endpoint: { id: `e${String(n).padStart(23, '0')}`, name: `HOST-${String(n).padStart(3, '0')}` } },
    ...over,
  };
}

export function alert(incidentId: string, atMs: number, rule: { id: string | null; name?: string | null; criteria?: unknown } | null) {
  return {
    _id: `8${incidentId.slice(1, 12)}${String(atMs % 1e12).padStart(12, '0')}`,
    type: 184, incidentId, companyId: 'e5e5e5e5e5e5e5e5e5e5e5e5', created: ct(atMs),
    heurId: 55004, detection: { name: 'Example detection', type: 1, class: null }, name: 'Example alert', severity: 3, score: 50,
    userDetectionRuleId: rule ? rule.id : null,
    userDetectionRules: rule ? (rule.criteria === undefined ? criteria64(MATCHED) : rule.criteria) : null,
    ...(rule && rule.name !== undefined ? { userDetectionDetails: rule.name === null ? null : { name: rule.name } } : {}),
  };
}

/** A fake console for the lane: rule pages, incident pages, alert pages; counts the calls. */
export class FakeRulesConsole implements RulesLaneConsole {
  rules: unknown[] = [CONSOLE_BASIC, CONSOLE_YARA, CONSOLE_OFF];
  incidents: Array<ReturnType<typeof incident>> = [];
  alerts = new Map<string, unknown[]>();
  session = true;
  calls: string[] = [];
  failRules: Error | null = null;
  failIncidents: Error | null = null;

  hasSession(): boolean { return this.session; }

  async readDetectionRules(page: number, limit: number) {
    this.calls.push(`rules:${page}`);
    if (this.failRules) throw this.failRules;
    return { data: this.rules.slice((page - 1) * limit, page * limit), total: this.rules.length };
  }

  async readIncidents(page: number, limit: number) {
    this.calls.push(`incidents:${page}`);
    if (this.failIncidents) throw this.failIncidents;
    const sorted = [...this.incidents].sort((a, b) => (a.lastUpdated < b.lastUpdated ? 1 : -1));
    return { data: sorted.slice((page - 1) * limit, page * limit), total: sorted.length };
  }

  /** Per-rule filter (RULES_INCIDENT_RULE_FILTER): rule id → incident ids; `filterFail` simulates an unknown property. */
  byRule = new Map<string, string[]>();
  filterSent: Array<{ property: string; value: string[] }> = [];
  filterFail: Error | null = null;

  async readIncidentsWhere(extra: { property: string; value: string[] }, page: number, limit: number) {
    this.calls.push(`where:${extra.value.join(',')}:${page}`);
    this.filterSent.push(extra);
    if (this.filterFail) throw this.filterFail;
    const ids = this.byRule.get(extra.value[0]) ?? [];
    const all = this.incidents.filter(i => ids.includes(i._id));
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }

  async readIncidentAlerts(incidentId: string, page: number, limit: number) {
    this.calls.push(`alerts:${incidentId}:${page}`);
    const all = this.alerts.get(incidentId) ?? [];
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }
}
