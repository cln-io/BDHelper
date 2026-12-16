/**
 * Rules model: the console's DetectionRules.readRecords records and the Public API's getCustomRulesList items to one
 * rule model, the alert → rule link (tolerant: absent / null / bad base64 / bad JSON), link aggregation, settings.
 */
import {
  alertRuleLink, consoleMs, criteriaOf, decodeMatchedCriteria, readRulesAlertReads, readRulesIncidentMaxPages, readRulesIncidentRuleFilter, readRulesIncidentWindowDays,
  readRulesSource, readRulesSyncInterval, ruleFromConsole, ruleFromPublicApi, openIncidentStatuses, incidentStatusLabel,
} from '../../src/dashboard/rules.js';
import { aggregateLinks, incidentMeta } from '../../src/dashboard/rules-sync.js';
import { rulesLaneConsole } from '../../src/dashboard/rules-console.js';
import {
  CONSOLE_BASIC, CONSOLE_OFF, CONSOLE_YARA, MATCHED, PUBLIC_API_ADVANCED, PUBLIC_API_ITEM, RULE_BASIC_ID, RULE_YARA_ID, alert, criteria64, incident,
} from './rules-fixtures.js';

describe('rule model', () => {
  it('reads a Basic rule of the console (criteria, EDRQL, actions, targets, owner)', () => {
    const r = ruleFromConsole(CONSOLE_BASIC)!;
    expect(r).toMatchObject({
      id: RULE_BASIC_ID, name: 'Script written to a scripts-share folder', enabled: true, status: 1, severity: 3, kind: 'basic', kindCode: 0,
      target: 'file', owner: 'rule.author@example.com', created: '2026-11-02T09:15:00', lastModified: '2026-12-03T11:34:05',
      criteriaModified: '2026-12-03T11:34:05', automaticActionsEnabled: true, generateRca: true, targetCompanies: ['Example Company'], targetTags: 0,
      yara: null, source: 'console',
    });
    expect(r.description).toContain('.vbs');
    expect(r.criteria).toEqual([
      { field: 'File.FullPathName', relation: 'contains', values: ['\\scripts-share\\'], operator: null },
      { field: 'File.Name', relation: 'contains', values: ['.vbs'], operator: 'AND' },
      { field: 'File.Operation', relation: 'any', values: ['write', 'create', 'rename', 'copy'], operator: null },
    ]);
    expect(r.edrql).toContain('File.Name');
    expect(r.automaticActions).toEqual([
      { type: 1, label: 'Isolate endpoint', enabled: false }, { type: 2, label: 'Collect investigation package', enabled: true }, { type: 3, label: 'Add to Sandbox', enabled: false },
    ]);
    // Only the model's fields: no raw record, no company ids, no owner id
    expect(JSON.stringify(r)).not.toContain('f6f6f6f6');
  });

  it('reads a YARA rule (source text kept as is, string tags, endpoint tags counted) and a disabled one', () => {
    const y = ruleFromConsole(CONSOLE_YARA)!;
    expect(y).toMatchObject({ id: RULE_YARA_ID, kind: 'yara', severity: 2, tags: ['YARA'], targetTags: 1, criteria: [], target: null });
    expect(y.yara).toContain('rule Example_Marker');
    expect(y.yara).toContain('"<test> & marker"');
    expect(y.description).toBeNull();
    const off = ruleFromConsole(CONSOLE_OFF)!;
    expect(off).toMatchObject({ enabled: false, status: 0, target: 'process', description: null, edrql: null });
  });

  it('tolerates odd records: no id = skipped, unknown type / status, object tags, scalar values', () => {
    expect(ruleFromConsole({ name: 'x' })).toBeNull();
    expect(ruleFromConsole(null)).toBeNull();
    const r = ruleFromConsole({ _id: 'x1', status: 7, type: 9, tags: [{ name: 'Tag A' }, { id: 't2' }, 5], severity: '4', query: { rules: [{ field: 'A', relation: 'is', value: 3 }, { relation: 'no field' }] } })!;
    expect(r).toMatchObject({ enabled: null, status: 7, kind: 'basic', kindCode: 9, tags: ['Tag A', 't2'], severity: 4, name: '(no name)' });
    expect(r.criteria).toEqual([{ field: 'A', relation: 'is', values: ['3'], operator: null }]);
    expect(criteriaOf('nope')).toEqual([]);
  });

  it('reads Public API items (settings, subtype, alert name filter, automatic actions)', () => {
    const r = ruleFromPublicApi(PUBLIC_API_ITEM)!;
    expect(r).toMatchObject({
      id: RULE_BASIC_ID, enabled: true, severity: 3, kind: 'basic', kindCode: 0, target: 'file', owner: 'rule.author', tags: ['example'],
      alertName: 'Example alert name', automaticActionsEnabled: true, source: 'public-api',
    });
    expect(r.criteria).toEqual([{ field: 'File.Name', relation: 'contains', values: ['.vbs'], operator: null }]);
    expect(r.automaticActions).toEqual([{ type: 6, label: 'Quarantine', enabled: true }]);
    const a = ruleFromPublicApi(PUBLIC_API_ADVANCED)!;
    expect(a).toMatchObject({ kind: 'advanced', enabled: false, advancedQuery: 'process where name == "example.exe"', targetCompanies: ['Example Company'] });
    expect(ruleFromPublicApi({ name: 'no id' })).toBeNull();
  });
});

describe('alert → rule link', () => {
  it('decodes base64 JSON criteria as the console panel does', () => {
    expect(decodeMatchedCriteria(criteria64(MATCHED))).toEqual({
      state: 'ok', value: { type: 'file', criteria: [{ field: 'File.Name', relation: 'contains', values: ['.vbs'], operator: null }], alertName: null },
    });
    expect(decodeMatchedCriteria({ type: 'process', rules: [], detection: 'Alert X' }).value).toEqual({ type: 'process', criteria: [], alertName: 'Alert X' });
  });

  it('bad base64 or JSON is unavailable, empty is none', () => {
    expect(decodeMatchedCriteria('%%% not base64').state).toBe('unavailable');
    expect(decodeMatchedCriteria(Buffer.from('{not json').toString('base64')).state).toBe('unavailable');
    expect(decodeMatchedCriteria(Buffer.from('"a string"').toString('base64')).state).toBe('unavailable');
    expect(decodeMatchedCriteria(Buffer.from('{}').toString('base64')).state).toBe('unavailable');
    expect(decodeMatchedCriteria(null).state).toBe('none');
    expect(decodeMatchedCriteria('').state).toBe('none');
    expect(decodeMatchedCriteria(42).state).toBe('unavailable');
  });

  it('an alert names a rule only with a string id (absent, null, other types: no link)', () => {
    const inc = incident(1, Date.parse('2026-12-01T10:00:00Z'));
    expect(alertRuleLink(alert(inc._id, Date.parse('2026-12-01T10:00:00Z'), null))).toBeNull();
    expect(alertRuleLink({ userDetectionRuleId: 12 })).toBeNull();
    expect(alertRuleLink({})).toBeNull();
    expect(alertRuleLink('x')).toBeNull();
    const l = alertRuleLink(alert(inc._id, Date.parse('2026-12-01T10:00:00Z'), { id: RULE_BASIC_ID, name: 'Rule name at alert time' }))!;
    expect(l).toMatchObject({ ruleId: RULE_BASIC_ID, ruleName: 'Rule name at alert time', criteriaState: 'ok', at: '2026-12-01T10:00:00' });
    // userDetectionDetails absent (the rule was deleted): no name, still linked
    expect(alertRuleLink(alert(inc._id, 0, { id: RULE_BASIC_ID }))!.ruleName).toBeNull();
    expect(alertRuleLink(alert(inc._id, 0, { id: RULE_BASIC_ID, criteria: 'garbage!!' }))!.criteriaState).toBe('unavailable');
  });

  it('aggregates per rule: count, first / last alert, newest name and criteria', () => {
    const t = (h: number) => Date.parse('2026-12-01T00:00:00Z') + h * 3_600_000;
    const links = [
      alertRuleLink(alert('9x', t(5), { id: 'r1', name: 'Newest name' }))!,
      alertRuleLink(alert('9x', t(1), { id: 'r1', name: 'Old name', criteria: 'bad!' }))!,
      alertRuleLink(alert('9x', t(3), { id: 'r2', name: null }))!,
    ];
    const agg = aggregateLinks(links);
    expect(agg).toHaveLength(2);
    const r1 = agg.find(a => a.ruleId === 'r1')!;
    expect(r1).toMatchObject({ alerts: 2, firstAt: '2026-12-01T01:00:00', lastAt: '2026-12-01T05:00:00', ruleName: 'Newest name', criteriaState: 'ok' });
    expect(agg.find(a => a.ruleId === 'r2')).toMatchObject({ alerts: 1, ruleName: null });
  });

  it('reads an incident record (host, endpoint, times) and skips records without an id or time', () => {
    const at = Date.parse('2026-12-01T10:00:00Z');
    expect(incidentMeta(incident(7, at))).toMatchObject({ number: 1007, host: 'HOST-007', type: 2, status: 1, lastUpdated: '2026-12-01T10:00:00', updatedMs: at });
    expect(incidentMeta({ _id: 'x' })).toBeNull();
    expect(incidentMeta({ lastUpdated: '2026-12-01T10:00:00' })).toBeNull();
  });
});

describe('settings', () => {
  it('reads the environment with defaults and bounds', () => {
    expect(readRulesSyncInterval({})).toBe(900);
    expect(readRulesSyncInterval({ RULES_SYNC_INTERVAL_SEC: '0' })).toBe(0);
    expect(readRulesSyncInterval({ RULES_SYNC_INTERVAL_SEC: '5' })).toBe(60);
    expect(readRulesSyncInterval({ RULES_SYNC_INTERVAL_SEC: 'x' })).toBe(900);
    expect(readRulesSource({})).toBe('console');
    expect(readRulesSource({ RULES_SOURCE: 'public-api' })).toBe('public-api');
    expect(readRulesSource({ RULES_SOURCE: 'nonsense' })).toBe('console');
    expect(readRulesIncidentWindowDays({})).toBe(30);
    expect(readRulesIncidentWindowDays({ RULES_INCIDENT_WINDOW_DAYS: '999' })).toBe(365);
    expect(readRulesIncidentMaxPages({})).toBe(5);
    // The per-rule incident filter: on by default with the property captured live; explicit empty / off disables it
    expect(readRulesIncidentRuleFilter({})).toEqual({ property: 'searchFields.values.userDetectionRulesIds', invalid: false });
    expect(readRulesIncidentRuleFilter({ RULES_INCIDENT_RULE_FILTER: '' })).toEqual({ property: null, invalid: false });
    expect(readRulesIncidentRuleFilter({ RULES_INCIDENT_RULE_FILTER: ' off ' })).toEqual({ property: null, invalid: false });
    expect(readRulesIncidentRuleFilter({ RULES_INCIDENT_RULE_FILTER: 'OFF' })).toEqual({ property: null, invalid: false });
    expect(readRulesIncidentRuleFilter({ RULES_INCIDENT_RULE_FILTER: 'example.other_property' })).toEqual({ property: 'example.other_property', invalid: false });
    expect(readRulesIncidentRuleFilter({ RULES_INCIDENT_RULE_FILTER: 'bad property!' })).toEqual({ property: null, invalid: true });
    expect(readRulesAlertReads({})).toBe(50);
    expect(readRulesAlertReads({ RULES_ALERT_READS_PER_RUN: '0' })).toBe(0);
    expect(openIncidentStatuses({})).toEqual([1, 2]);
    expect(incidentStatusLabel(4, {})).toBe('false positive');
    expect(incidentStatusLabel(9, {})).toBe('status 9');
    expect(consoleMs('2026-12-03T11:34:05')).toBe(Date.parse('2026-12-03T11:34:05Z'));
    expect(Number.isNaN(consoleMs('nope'))).toBe(true);
  });
});

describe('rulesLaneConsole per-rule incident read (the request the console grid sends)', () => {
  it('UnifiedIncidents.readRecords: every status, assignee null, empty alert search, the rule filter with an array value', async () => {
    const sent: unknown[][] = [];
    const client = { makeModelRequestNoLogin: async (...args: unknown[]) => { sent.push(args); return { result: { data: [], total: 0 } }; } };
    const lc = rulesLaneConsole(client as never);
    const res = await lc.readIncidentsWhere!({ property: 'searchFields.values.userDetectionRulesIds', value: ['0123456789abcdef01234567'] }, 1, 100);
    expect(res).toEqual({ data: [], total: 0 });
    expect(sent).toEqual([['CCORE', 'UnifiedIncidents', 'readRecords', {
      page: 1, limit: 100,
      filter: [
        { property: 'status', value: [1, 2, 4, 3] },
        { property: 'assignee', value: null },
        { property: 'searchFields.values.alerts', value: '' },
        { property: 'searchFields.values.userDetectionRulesIds', value: ['0123456789abcdef01234567'] },
      ],
    }]]);
  });
});
