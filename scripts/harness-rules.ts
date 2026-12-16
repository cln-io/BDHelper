/**
 * LOCAL UI HARNESS: a fake console for the Rules page (dashboard-harness.ts). Invented data only: 14 custom detection
 * rules (Basic with criteria and an EDR query, YARA, one advanced, some disabled, one name shared by two rules) and
 * ~120 EDR incidents over 40 days whose alerts link them to rules in every way the lane knows: userDetectionRuleId
 * with base64 matched criteria, one with a broken criteria value (shown "unavailable"), alert names equal to a rule
 * name (the alert_name fallback), a rule id the list no longer has (a deleted rule), and the per-rule incident filter
 * (searchFields.values.userDetectionRulesIds, on by default; answered for any property name here). Host names come from the harness's hosts.
 */
import type { RulesLaneConsole } from '../src/dashboard/rules-sync.js';

const DAY = 86_400_000;
const HOUR = 3_600_000;
const COMPANY = { _id: 'c0c0c0c0c0c0c0c0c0c0c0c0', name: 'Example Company' };
const OWNERS = ['alice.admin@example.com', 'carol.sec@example.com', 'erin.audit@example.com'];

const hex = (n: number, p: string): string => `${p}${n.toString(16).padStart(24 - p.length, '0')}`;
const ct = (ms: number): string => new Date(ms).toISOString().slice(0, 19);
const b64 = (o: unknown): string => Buffer.from(JSON.stringify(o), 'utf8').toString('base64');

interface RuleDef { name: string; details?: string; type: 0 | 1; severity: 1 | 2 | 3; status: 0 | 1; target?: string; rules?: Array<{ field: string; relation: string; value: string[]; operator?: string }>; edrql?: string; yara?: string; tags?: string[]; actions?: number[] }

const DEFS: RuleDef[] = [
  { name: 'Script written to a scripts-share folder', details: 'A .vbs or .js file written under a scripts-share path', type: 0, severity: 3, status: 1, target: 'file',
    rules: [{ field: 'File.FullPathName', relation: 'contains', value: ['\\scripts-share\\'] }, { field: 'File.Name', relation: 'contains', value: ['.vbs', '.js'], operator: 'AND' }, { field: 'File.Operation', relation: 'any', value: ['write', 'create', 'rename', 'copy'] }],
    edrql: "File.FullPathName:'''*\\\\scripts-share\\\\*''' AND (File.Name:'''*.vbs*''' OR File.Name:'''*.js*''')", actions: [2] },
  { name: 'Encoded PowerShell from an Office process', details: 'powershell.exe with -enc started by winword.exe or excel.exe', type: 0, severity: 3, status: 1, target: 'process',
    rules: [{ field: 'Process.Name', relation: 'is', value: ['powershell.exe', 'pwsh.exe'] }, { field: 'Process.CommandLine', relation: 'contains', value: ['-enc', '-encodedcommand'], operator: 'AND' }, { field: 'Process.Parent.Name', relation: 'is', value: ['winword.exe', 'excel.exe'] }],
    edrql: "Process.Name:'''powershell.exe''' AND Process.CommandLine:'''*-enc*''' AND Process.Parent.Name:('''winword.exe''' OR '''excel.exe''')", actions: [1, 4] },
  { name: 'Remote admin tool outside IT', type: 0, severity: 2, status: 1, target: 'process', tags: ['remote-access'],
    rules: [{ field: 'Process.Name', relation: 'is', value: ['example-remote.exe', 'example-vnc.exe'] }] },
  { name: 'Connection to a parked test domain', type: 0, severity: 1, status: 1, target: 'connection',
    rules: [{ field: 'Connection.DestinationHost', relation: 'ends with', value: ['.example.net'] }] },
  { name: 'Run key added by a user-writable binary', type: 0, severity: 2, status: 1, target: 'registry',
    rules: [{ field: 'Registry.Key', relation: 'contains', value: ['\\CurrentVersion\\Run'] }, { field: 'Process.Path', relation: 'contains', value: ['\\AppData\\', '\\Temp\\'], operator: 'AND' }] },
  { name: 'Example YARA marker', details: 'Finds files carrying the EXAMPLE-MARKER test string', type: 1, severity: 2, status: 1, tags: ['YARA'],
    yara: 'rule Example_Marker\n{\n  meta:\n    author = "example"\n    description = "test marker <b>not html</b>"\n  strings:\n    $a = "EXAMPLE-MARKER" ascii wide\n    $b = { 45 58 41 4D 50 4C 45 }\n  condition:\n    any of them\n}' },
  { name: 'Example packed loader (YARA)', type: 1, severity: 3, status: 1,
    yara: 'rule Example_Packed_Loader\n{\n  strings:\n    $mz = { 4D 5A }\n    $s1 = "example-loader" nocase\n  condition:\n    $mz at 0 and $s1\n}' },
  { name: 'Old test rule (disabled)', type: 0, severity: 1, status: 0, target: 'process', rules: [{ field: 'Process.Name', relation: 'is', value: ['example-test.exe'] }] },
  { name: 'Certutil download', type: 0, severity: 2, status: 0, target: 'process', rules: [{ field: 'Process.CommandLine', relation: 'contains', value: ['certutil', '-urlcache'] }] },
  { name: 'Shadow copy deletion', details: 'vssadmin or wmic deleting shadow copies', type: 0, severity: 3, status: 1, target: 'process', actions: [1, 4, 6],
    rules: [{ field: 'Process.CommandLine', relation: 'contains', value: ['delete shadows', 'shadowcopy delete'] }] },
  { name: 'Duplicate rule name', type: 0, severity: 1, status: 1, target: 'file', rules: [{ field: 'File.Name', relation: 'is', value: ['example-a.txt'] }] },
  { name: 'Duplicate rule name', type: 0, severity: 1, status: 1, target: 'file', rules: [{ field: 'File.Name', relation: 'is', value: ['example-b.txt'] }] },
  { name: 'LSASS access by an unsigned process', type: 0, severity: 3, status: 1, target: 'process', rules: [{ field: 'Process.TargetName', relation: 'is', value: ['lsass.exe'] }, { field: 'Process.Signed', relation: 'is', value: ['false'], operator: 'AND' }] },
  { name: 'Quiet rule that never fired', type: 0, severity: 2, status: 1, target: 'file', rules: [{ field: 'File.Name', relation: 'is', value: ['example-never.bin'] }] },
];

export const HARNESS_DELETED_RULE = hex(999, 'dd');

export class FakeRulesConsole implements RulesLaneConsole {
  private readonly rules: Array<Record<string, unknown>>;
  private readonly incidents: Array<Record<string, any>> = [];
  private readonly alerts = new Map<string, unknown[]>();
  private readonly byRule = new Map<string, string[]>();

  constructor(hosts: string[], now = Date.now()) {
    this.rules = DEFS.map((d, i) => {
      const created = now - (90 - i * 5) * DAY;
      const modified = created + (i % 4) * 3 * DAY + 7 * HOUR;
      return {
        _id: hex(i + 1, 'a1'), companyId: COMPANY._id, name: d.name, details: d.details ?? '', created: ct(created), lastModified: ct(modified),
        matchingCriteriaModifiedOn: ct(modified), status: d.status, type: d.type, ruleType: 0, severity: d.severity, tags: d.tags ?? [],
        owner: { id: hex(i % 3 + 1, 'f0'), name: OWNERS[i % 3] }, canEdit: true, canScan: d.type === 1, generateRca: i % 2 === 0,
        enableAutomaticActions: !!d.actions, automaticActions: [1, 2, 3, 4, 5, 6, 7].map(t => ({ type: t, enabled: !!d.actions?.includes(t) })),
        targets: { companies: [COMPANY], companyId: COMPANY._id, emptyTarget: false, ...(i === 2 ? { endpointTags: [{ tagId: hex(1, '7a'), companyId: COMPANY._id }] } : {}) },
        query: d.type === 1 ? { yara: d.yara } : { type: d.target, edrql: d.edrql ?? '', rules: d.rules ?? [] },
      };
    });
    // Rule index → incidents it raised (weights: some rules busy, some quiet, one never)
    const plan: Array<[number, number]> = [[0, 34], [1, 12], [2, 9], [3, 22], [4, 5], [5, 7], [6, 3], [9, 2], [12, 4], [10, 2]];
    let n = 0;
    for (const [ri, count] of plan) {
      const rule = this.rules[ri];
      for (let k = 0; k < count; k++) {
        n++;
        const at = now - ((n * 7919) % (40 * 24)) * HOUR - (n % 50) * 60_000;
        const id = hex(n, '9');
        const status = n % 5 === 0 ? 3 : n % 7 === 0 ? 4 : n % 3 === 0 ? 2 : 1;
        this.incidents.push({
          _id: id, number: 4000 + n, status, priority: 1 + (n % 3), score: 30 + ((n * 13) % 70), type: 2, created: ct(at - 2 * HOUR), lastUpdated: ct(at),
          company: COMPANY, specifics: { endpoint: { id: hex(n % hosts.length, 'e'), name: hosts[n % hosts.length] } },
        });
        const alertAt = at - 30 * 60_000;
        const base = { _id: hex(n, '8'), incidentId: id, type: 184, created: ct(alertAt), severity: rule.severity, score: 50 };
        const ruleId = String(rule._id);
        const d = DEFS[ri];
        const viaName = ri === 3 && k % 2 === 0; // half of one rule's incidents only by the alert name
        const crit = n === 3 ? 'not*valid*base64' : b64({ type: d.target ?? 'yara', rules: (d.rules ?? []).slice(0, 2), detection: null });
        this.alerts.set(id, [
          viaName ? { ...base, name: d.name, userDetectionRuleId: null, userDetectionRules: null }
            : { ...base, name: d.name, userDetectionRuleId: ruleId, userDetectionRules: crit, userDetectionDetails: { name: d.name } },
          { ...base, _id: hex(n, '81'), name: 'Example generic detection', userDetectionRuleId: null, userDetectionRules: null },
        ]);
        if (k % 4 === 0) this.byRule.set(ruleId, [...(this.byRule.get(ruleId) ?? []), id]);
      }
    }
    // Incidents of a rule deleted since, and some without any custom-rule alert
    for (let k = 0; k < 3; k++) {
      n++;
      const at = now - (k * 5 + 2) * DAY;
      const id = hex(n, '9');
      this.incidents.push({ _id: id, number: 4000 + n, status: 3, priority: 1, score: 35, type: 2, created: ct(at - HOUR), lastUpdated: ct(at), specifics: { endpoint: { id: hex(k, 'e'), name: hosts[k] } } });
      this.alerts.set(id, [{ _id: hex(n, '8'), incidentId: id, created: ct(at), name: 'Deleted example rule', userDetectionRuleId: HARNESS_DELETED_RULE, userDetectionDetails: null, userDetectionRules: null }]);
    }
    for (let k = 0; k < 15; k++) {
      n++;
      const at = now - (k * 2 + 1) * DAY;
      const id = hex(n, '9');
      this.incidents.push({ _id: id, number: 4000 + n, status: 1, priority: 2, score: 60, type: 2, created: ct(at - HOUR), lastUpdated: ct(at), specifics: { endpoint: { id: hex(k, 'e'), name: hosts[(k * 3) % hosts.length] } } });
      this.alerts.set(id, [{ _id: hex(n, '8'), incidentId: id, created: ct(at), name: 'Example generic detection', userDetectionRuleId: null }]);
    }
  }

  async readDetectionRules(page: number, limit: number) {
    await new Promise(r => setTimeout(r, 150));
    return { data: this.rules.slice((page - 1) * limit, page * limit), total: this.rules.length };
  }

  async readIncidents(page: number, limit: number) {
    const sorted = [...this.incidents].sort((a, b) => (a.lastUpdated < b.lastUpdated ? 1 : -1));
    return { data: sorted.slice((page - 1) * limit, page * limit), total: sorted.length };
  }

  async readIncidentAlerts(incidentId: string, page: number, limit: number) {
    const all = this.alerts.get(incidentId) ?? [];
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }

  async readIncidentsWhere(extra: { property: string; value: string[] }, page: number, limit: number) {
    const ids = this.byRule.get(extra.value[0]) ?? [];
    const all = this.incidents.filter(i => ids.includes(i._id));
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }
}
