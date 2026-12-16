/**
 * Rules page storage: its own SQLite file (RULES_DB_PATH, default DATA_DIR/rules.db; :memory: under NODE_ENV=test),
 * WAL + busy_timeout like the other lane databases. One file for one lifecycle: the rule list, the incidents the lane
 * scanned and the links between them are joined on every list request (counts per rule), so they live together.
 *
 *  - rules: the custom detection rules as last read (normalised RuleRecord as JSON plus the columns the page filters
 *    and sorts on); rows a complete read no longer lists are dropped.
 *  - rule_incidents: EDR incidents of the scan window (number, status, host, times) and whether their alerts were read
 *    for their current lastUpdated (scanned_for).
 *  - rule_links: rule × incident with the alert count, first / last alert time, the rule name the alerts carried and
 *    the matched criteria of the newest alert (decoded; 'unavailable' when the console's value did not decode).
 *  - rules_lane: claim, the two parts' schedules and outcomes (rule list, incident links), the page's re-read requests.
 *
 * The lane (rules-sync.ts) and the web side (services/rules.ts, the Status card) meet only here. Everything is a cache:
 * losing the file costs one rule read and one scan of the window.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';
import { databasePath } from '../server/data-dir.js';
import { nameKey, type CriteriaState, type MatchedCriteria, type RuleKind, type RuleLinkMethod, type RuleRecord, type RulesSource } from './rules.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  search TEXT NOT NULL,
  enabled INTEGER,
  severity INTEGER,
  kind TEXT,
  created TEXT,
  last_modified TEXT,
  data TEXT NOT NULL,
  seen_ms INTEGER NOT NULL,
  filter_ms INTEGER
);
CREATE INDEX IF NOT EXISTS rules_name ON rules (name_lc);
CREATE TABLE IF NOT EXISTS rule_incidents (
  id TEXT PRIMARY KEY,
  number INTEGER,
  type INTEGER,
  status INTEGER,
  priority INTEGER,
  score INTEGER,
  host TEXT,
  endpoint_id TEXT,
  created TEXT,
  last_updated TEXT,
  updated_ms INTEGER NOT NULL,
  scanned_for TEXT,
  scanned_ms INTEGER,
  alerts_read INTEGER,
  alerts_total INTEGER,
  alerts_partial INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS rule_incidents_updated ON rule_incidents (updated_ms DESC);
CREATE TABLE IF NOT EXISTS rule_links (
  rule_id TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  alerts INTEGER NOT NULL,
  first_at TEXT,
  last_at TEXT,
  last_ms INTEGER,
  rule_name TEXT,
  criteria TEXT,
  criteria_state TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT 'alert_rule_id',
  PRIMARY KEY (rule_id, incident_id)
);
CREATE INDEX IF NOT EXISTS rule_links_incident ON rule_links (incident_id);
CREATE TABLE IF NOT EXISTS rule_filter_links (
  rule_id TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  seen_ms INTEGER NOT NULL,
  PRIMARY KEY (rule_id, incident_id)
);
CREATE INDEX IF NOT EXISTS rule_filter_links_incident ON rule_filter_links (incident_id);
CREATE TABLE IF NOT EXISTS rules_lane (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  claim_owner TEXT,
  claimed_at TEXT,
  ticked_at TEXT,
  last_started_at TEXT,
  last_finished_at TEXT,
  requested_at TEXT,
  rules_source TEXT,
  rules_state TEXT,
  rules_message TEXT,
  rules_ok_at TEXT,
  rules_at TEXT,
  rules_error TEXT,
  rules_failures INTEGER NOT NULL DEFAULT 0,
  rules_next_at TEXT,
  rules_total INTEGER,
  rules_ms INTEGER,
  links_state TEXT,
  links_message TEXT,
  links_ok_at TEXT,
  links_at TEXT,
  links_error TEXT,
  links_failures INTEGER NOT NULL DEFAULT 0,
  links_next_at TEXT,
  links_ms INTEGER,
  links_pages INTEGER,
  links_alert_reads INTEGER,
  links_complete INTEGER NOT NULL DEFAULT 0,
  links_oldest TEXT,
  links_window_days INTEGER
);
INSERT OR IGNORE INTO rules_lane (id) VALUES (1);
`;

/** State of one part of the lane: what the Status card and the page say. */
export type RulesPartState = 'ok' | 'not_configured' | 'not_enabled' | 'waiting_session' | 'failing' | 'off' | null;

export interface RulesLaneState {
  claimOwner: string | null;
  claimedAt: string | null;
  tickedAt: string | null;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  requestedAt: string | null;
  rulesSource: RulesSource | null;
  rulesState: RulesPartState;
  rulesMessage: string | null;
  rulesOkAt: string | null;
  rulesAt: string | null;
  rulesError: string | null;
  rulesFailures: number;
  rulesNextAt: string | null;
  rulesTotal: number | null;
  rulesMs: number | null;
  linksState: RulesPartState;
  linksMessage: string | null;
  linksOkAt: string | null;
  linksAt: string | null;
  linksError: string | null;
  linksFailures: number;
  linksNextAt: string | null;
  linksMs: number | null;
  linksPages: number | null;
  linksAlertReads: number | null;
  /** The last incident list read reached the window's start (else only the newest RULES_INCIDENT_MAX_PAGES pages). */
  linksComplete: boolean;
  /** Oldest incident update time the last list read reached (console time). */
  linksOldest: string | null;
  linksWindowDays: number | null;
}

const LANE_COLS: Record<string, string> = {
  lastStartedAt: 'last_started_at', lastFinishedAt: 'last_finished_at', requestedAt: 'requested_at',
  rulesSource: 'rules_source', rulesState: 'rules_state', rulesMessage: 'rules_message', rulesOkAt: 'rules_ok_at', rulesAt: 'rules_at',
  rulesError: 'rules_error', rulesFailures: 'rules_failures', rulesNextAt: 'rules_next_at', rulesTotal: 'rules_total', rulesMs: 'rules_ms',
  linksState: 'links_state', linksMessage: 'links_message', linksOkAt: 'links_ok_at', linksAt: 'links_at', linksError: 'links_error',
  linksFailures: 'links_failures', linksNextAt: 'links_next_at', linksMs: 'links_ms', linksPages: 'links_pages',
  linksAlertReads: 'links_alert_reads', linksComplete: 'links_complete', linksOldest: 'links_oldest', linksWindowDays: 'links_window_days',
};

/** An incident as the lane stores it (from UnifiedIncidents.readRecords). */
export interface RuleIncidentMeta {
  id: string;
  number: number | null;
  type: number | null;
  status: number | null;
  priority: number | null;
  score: number | null;
  host: string | null;
  endpointId: string | null;
  created: string | null;
  lastUpdated: string | null;
  updatedMs: number;
}

/** One rule × incident link of a scan (aggregated over the incident's alerts). */
export interface RuleLinkInput {
  method: 'alert_rule_id' | 'alert_name';
  ruleId: string;
  alerts: number;
  firstAt: string | null;
  lastAt: string | null;
  lastMs: number | null;
  ruleName: string | null;
  criteria: MatchedCriteria | null;
  criteriaState: CriteriaState;
}


export type RuleSort = 'name' | 'severity' | 'enabled' | 'kind' | 'open' | 'total' | 'hit' | 'modified' | 'created';
export const RULE_SORTS: readonly RuleSort[] = ['name', 'severity', 'enabled', 'kind', 'open', 'total', 'hit', 'modified', 'created'];

export interface RuleListQuery {
  q?: string | null;
  enabled?: boolean | null;
  severity?: number | null;
  kind?: RuleKind | null;
  /** Only rules with at least one linked incident in the window. */
  hits?: boolean;
  sort: RuleSort;
  dir: 'asc' | 'desc';
  page: number;
  perPage: number;
  /** Incidents updated before this (ms) are outside the window and not counted. */
  windowStartMs: number;
  openStatuses: number[];
}

export interface RuleCounts {
  open: number;
  total: number;
  /** Time of the newest linked alert (as the console sent it), else the incident's last update. */
  lastHit: string | null;
}

export interface RuleIncidentRow {
  incident: RuleIncidentMeta & { alertsRead: number | null; alertsTotal: number | null; alertsPartial: boolean; scannedAt: string | null };
  alerts: number;
  firstAt: string | null;
  lastAt: string | null;
  ruleName: string | null;
  criteria: MatchedCriteria | null;
  criteriaState: CriteriaState;
  /** How the link was found (rules.ts RuleLinkMethod), strongest first. */
  methods: RuleLinkMethod[];
}

type Row = Record<string, unknown>;
const s = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const n = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

/** RULES_DB_PATH (trimmed), else DATA_DIR/rules.db (:memory: under NODE_ENV=test). */
export function readRulesDbPath(env: NodeJS.ProcessEnv = process.env): string {
  return databasePath('RULES_DB_PATH', env);
}

const SORT_SQL: Record<RuleSort, string> = {
  name: 'r.name_lc', severity: 'COALESCE(r.severity, -1)', enabled: 'COALESCE(r.enabled, -1)', kind: "COALESCE(r.kind, '')",
  open: 'COALESCE(a.open, 0)', total: 'COALESCE(a.total, 0)', hit: 'COALESCE(a.last_ms, -1)', modified: "COALESCE(r.last_modified, '')", created: "COALESCE(r.created, '')",
};

function searchOf(r: RuleRecord): string {
  return [r.id, r.name, r.description ?? '', r.target ?? '', r.owner ?? '', ...r.tags, ...r.criteria.flatMap(c => [c.field, ...c.values]), r.alertName ?? '',
    r.edrql ?? '', r.yara ?? '', r.advancedQuery ?? '']
    .join('\n').toLowerCase().slice(0, 50_000);
}

/**
 * Every rule ↔ incident link: from the alerts (rule_links: alert_rule_id or alert_name, with counts and criteria)
 * and from the console's per-rule incident filter (rule_filter_links: rule_id_filter), one row per pair.
 * `methods`: comma-separated, the filter first.
 */
const ALL_LINKS = `SELECT l.rule_id, l.incident_id, l.alerts, l.first_at, l.last_at, l.last_ms, l.rule_name, l.criteria, l.criteria_state,
    CASE WHEN EXISTS (SELECT 1 FROM rule_filter_links f WHERE f.rule_id = l.rule_id AND f.incident_id = l.incident_id) THEN 'rule_id_filter,' || l.method ELSE l.method END AS methods
  FROM rule_links l
  UNION ALL
  SELECT f.rule_id, f.incident_id, 0, NULL, NULL, NULL, NULL, NULL, 'none', 'rule_id_filter' FROM rule_filter_links f
  WHERE NOT EXISTS (SELECT 1 FROM rule_links l2 WHERE l2.rule_id = f.rule_id AND l2.incident_id = f.incident_id)`;

/** The lane lost its claim (another worker took it over): the run's writes are refused. */
export class RulesLaneLostError extends Error {
  constructor() {
    super('the rules lane claim was taken over by another worker');
    this.name = 'RulesLaneLostError';
  }
}

export class RulesStore {
  private db: sqlite3.Database | null = null;
  readonly ready: Promise<void>;

  constructor(readonly dbPath: string = readRulesDbPath()) {
    this.ready = new Promise<void>((resolve, reject) => {
      try {
        if (dbPath !== ':memory:') {
          const dir = path.dirname(path.resolve(dbPath));
          if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        }
        this.db = new sqlite3.Database(dbPath, err => (err ? reject(err) : resolve()));
      } catch (e) {
        reject(e);
      }
    })
      .then(() => this.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;').catch(() => undefined))
      .then(() => this.exec(SCHEMA));
    this.ready.catch(() => undefined);
  }

  private conn(): sqlite3.Database {
    if (!this.db) throw new Error(`rules database ${this.dbPath} is not open`);
    return this.db;
  }

  private exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.conn().exec(sql, err => (err ? reject(err) : resolve())));
  }

  private run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.conn().run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.conn().all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  private async get(sql: string, params: unknown[] = []): Promise<Row | undefined> {
    return (await this.all(sql, params))[0];
  }

  private txChain: Promise<unknown> = Promise.resolve();
  private tx<T>(fn: () => Promise<T>): Promise<T> {
    const go = async (): Promise<T> => {
      await this.exec('BEGIN IMMEDIATE');
      try {
        const out = await fn();
        await this.exec('COMMIT');
        return out;
      } catch (e) {
        await this.exec('ROLLBACK').catch(() => undefined);
        throw e;
      }
    };
    const p = this.txChain.then(go, go);
    this.txChain = p.catch(() => undefined);
    return p;
  }

  // ---------------------------------------------------------------- rules

  /** A complete read of the rule list: upsert every rule, drop the ones it no longer lists. */
  /** Inside a write transaction (BEGIN IMMEDIATE): refuse when `owner` no longer holds the lane claim. */
  private async checkLease(owner: string | undefined): Promise<void> {
    if (owner === undefined) return;
    const r = await this.get('SELECT claim_owner FROM rules_lane WHERE id = 1');
    if (!r || r.claim_owner !== owner) throw new RulesLaneLostError();
  }

  async replaceRules(rules: RuleRecord[], atMs: number, owner?: string): Promise<{ inserted: number; updated: number; removed: number }> {
    await this.ready;
    return this.tx(async () => {
      await this.checkLease(owner);
      let inserted = 0, updated = 0;
      for (const r of rules) {
        const data = JSON.stringify(r);
        const old = await this.get('SELECT data FROM rules WHERE id = ?', [r.id]);
        if (old && String(old.data) === data) {
          await this.run('UPDATE rules SET seen_ms = ? WHERE id = ?', [atMs, r.id]);
          continue;
        }
        const vals = [r.name, r.name.toLowerCase(), searchOf(r), r.enabled === null ? null : r.enabled ? 1 : 0, r.severity, r.kind, r.created, r.lastModified, data, atMs];
        if (old) {
          await this.run('UPDATE rules SET name = ?, name_lc = ?, search = ?, enabled = ?, severity = ?, kind = ?, created = ?, last_modified = ?, data = ?, seen_ms = ? WHERE id = ?', [...vals, r.id]);
          updated++;
        } else {
          await this.run('INSERT INTO rules (name, name_lc, search, enabled, severity, kind, created, last_modified, data, seen_ms, id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [...vals, r.id]);
          inserted++;
        }
      }
      const removed = (await this.run('DELETE FROM rules WHERE seen_ms < ?', [atMs])).changes;
      return { inserted, updated, removed };
    });
  }

  async countRules(): Promise<number> {
    await this.ready;
    return Number((await this.get('SELECT COUNT(*) AS n FROM rules'))?.n ?? 0);
  }

  async getRule(id: string): Promise<RuleRecord | null> {
    await this.ready;
    const r = await this.get('SELECT data FROM rules WHERE id = ?', [id]);
    if (!r) return null;
    try { return JSON.parse(String(r.data)) as RuleRecord; } catch { return null; }
  }

  private linkAgg(openStatuses: number[]): string {
    const open = openStatuses.filter(Number.isInteger).join(',') || '-999';
    return `SELECT l.rule_id AS rule_id, COUNT(*) AS total, SUM(CASE WHEN i.status IN (${open}) THEN 1 ELSE 0 END) AS open,
      MAX(COALESCE(l.last_ms, i.updated_ms)) AS last_ms, COALESCE(l.last_at, i.last_updated) AS last_at
      FROM (${ALL_LINKS}) l JOIN rule_incidents i ON i.id = l.incident_id WHERE i.updated_ms >= ? GROUP BY l.rule_id`;
  }

  /** One page of the rule list with the incident counts of the window, filtered and sorted in SQL. */
  async listRules(q: RuleListQuery): Promise<{ rows: Array<{ rule: RuleRecord; counts: RuleCounts }>; total: number }> {
    await this.ready;
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.q) { where.push('instr(r.search, ?) > 0'); params.push(q.q.toLowerCase()); }
    if (q.enabled === true || q.enabled === false) { where.push('r.enabled = ?'); params.push(q.enabled ? 1 : 0); }
    if (typeof q.severity === 'number') { where.push('r.severity = ?'); params.push(q.severity); }
    if (q.kind) { where.push('r.kind = ?'); params.push(q.kind); }
    if (q.hits) where.push('COALESCE(a.total, 0) > 0');
    const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const from = `FROM rules r LEFT JOIN (${this.linkAgg(q.openStatuses)}) a ON a.rule_id = r.id ${w}`;
    const dir = q.dir === 'asc' ? 'ASC' : 'DESC';
    const order = `${SORT_SQL[q.sort] ?? 'r.name_lc'} ${dir}, r.name_lc ASC, r.id ASC`;
    const [rows, count] = await Promise.all([
      this.all(`SELECT r.data AS data, a.total AS total, a.open AS open, a.last_at AS last_at ${from} ORDER BY ${order} LIMIT ? OFFSET ?`,
        [q.windowStartMs, ...params, q.perPage, (q.page - 1) * q.perPage]),
      this.get(`SELECT COUNT(*) AS n ${from}`, [q.windowStartMs, ...params]),
    ]);
    const out: Array<{ rule: RuleRecord; counts: RuleCounts }> = [];
    for (const r of rows) {
      try {
        out.push({ rule: JSON.parse(String(r.data)) as RuleRecord, counts: { open: Number(r.open ?? 0), total: Number(r.total ?? 0), lastHit: s(r.last_at) } });
      } catch { /* a broken row is skipped */ }
    }
    return { rows: out, total: Number(count?.n ?? 0) };
  }

  /** Counts of the whole list for the filters (kind, severity, on / off). */
  async ruleFacets(): Promise<{ kinds: Record<string, number>; severities: Record<string, number>; enabled: Record<string, number> }> {
    await this.ready;
    const [kinds, sev, en] = await Promise.all([
      this.all("SELECT COALESCE(kind, 'unknown') AS k, COUNT(*) AS n FROM rules GROUP BY k"),
      this.all("SELECT COALESCE(CAST(severity AS TEXT), 'unknown') AS k, COUNT(*) AS n FROM rules GROUP BY k"),
      this.all("SELECT CASE enabled WHEN 1 THEN 'on' WHEN 0 THEN 'off' ELSE 'unknown' END AS k, COUNT(*) AS n FROM rules GROUP BY k"),
    ]);
    const obj = (rows: Row[]) => Object.fromEntries(rows.map(r => [String(r.k), Number(r.n)]));
    return { kinds: obj(kinds), severities: obj(sev), enabled: obj(en) };
  }

  async ruleCounts(id: string, windowStartMs: number, openStatuses: number[]): Promise<RuleCounts> {
    await this.ready;
    const r = await this.get(`SELECT total, open, last_at FROM (${this.linkAgg(openStatuses)}) WHERE rule_id = ?`, [windowStartMs, id]);
    return { open: Number(r?.open ?? 0), total: Number(r?.total ?? 0), lastHit: s(r?.last_at) };
  }

  /** Name the alerts gave a rule id (a rule the list no longer has: deleted in the console). */
  async linkedRuleName(id: string): Promise<{ name: string | null; links: number }> {
    await this.ready;
    const r = await this.get(`SELECT COUNT(*) AS n, MAX(rule_name) AS name FROM (${ALL_LINKS}) WHERE rule_id = ?`, [id]);
    return { name: s(r?.name), links: Number(r?.n ?? 0) };
  }

  /** The incidents linked to a rule in the window, newest alert first. */
  async ruleIncidents(id: string, windowStartMs: number, page: number, perPage: number): Promise<{ rows: RuleIncidentRow[]; total: number }> {
    await this.ready;
    const [rows, count] = await Promise.all([
      this.all(`SELECT l.*, i.* FROM (${ALL_LINKS}) l JOIN rule_incidents i ON i.id = l.incident_id WHERE l.rule_id = ? AND i.updated_ms >= ?
        ORDER BY COALESCE(l.last_ms, i.updated_ms) DESC, i.id ASC LIMIT ? OFFSET ?`, [id, windowStartMs, perPage, (page - 1) * perPage]),
      this.get(`SELECT COUNT(*) AS n FROM (${ALL_LINKS}) l JOIN rule_incidents i ON i.id = l.incident_id WHERE l.rule_id = ? AND i.updated_ms >= ?`, [id, windowStartMs]),
    ]);
    return {
      rows: rows.map(r => {
        let criteria: MatchedCriteria | null = null;
        if (r.criteria) { try { criteria = JSON.parse(String(r.criteria)) as MatchedCriteria; } catch { criteria = null; } }
        return {
          incident: {
            id: String(r.id), number: n(r.number), type: n(r.type), status: n(r.status), priority: n(r.priority), score: n(r.score),
            host: s(r.host), endpointId: s(r.endpoint_id), created: s(r.created), lastUpdated: s(r.last_updated), updatedMs: Number(r.updated_ms),
            alertsRead: n(r.alerts_read), alertsTotal: n(r.alerts_total), alertsPartial: Number(r.alerts_partial) === 1,
            scannedAt: r.scanned_ms === null || r.scanned_ms === undefined ? null : new Date(Number(r.scanned_ms)).toISOString(),
          },
          alerts: Number(r.alerts), firstAt: s(r.first_at), lastAt: s(r.last_at), ruleName: s(r.rule_name), criteria,
          criteriaState: (s(r.criteria_state) as CriteriaState) ?? 'none',
          methods: (s(r.methods) ?? '').split(',').filter(Boolean) as RuleLinkMethod[],
        };
      }),
      total: Number(count?.n ?? 0),
    };
  }

  // ---------------------------------------------------------------- incidents (the scan)

  /** Incidents from a list read: new ones stored (pending), changed ones updated (pending again when lastUpdated moved). */
  async upsertIncidents(list: RuleIncidentMeta[], owner?: string): Promise<{ inserted: number; changed: number }> {
    await this.ready;
    if (!list.length) return { inserted: 0, changed: 0 };
    return this.tx(async () => {
      await this.checkLease(owner);
      let inserted = 0, changed = 0;
      for (const i of list) {
        const vals = [i.number, i.type, i.status, i.priority, i.score, i.host, i.endpointId, i.created, i.lastUpdated, i.updatedMs];
        const res = await this.run(`UPDATE rule_incidents SET number = ?, type = ?, status = ?, priority = ?, score = ?, host = ?, endpoint_id = ?, created = ?,
          last_updated = ?, updated_ms = ? WHERE id = ?`, [...vals, i.id]);
        if (res.changes) { changed++; continue; }
        await this.run(`INSERT INTO rule_incidents (number, type, status, priority, score, host, endpoint_id, created, last_updated, updated_ms, id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, [...vals, i.id]);
        inserted++;
      }
      return { inserted, changed };
    });
  }

  /** Incidents of the window whose alerts were not read for their current lastUpdated, newest first. */
  async pendingIncidents(windowStartMs: number, limit: number): Promise<RuleIncidentMeta[]> {
    await this.ready;
    const rows = await this.all(`SELECT * FROM rule_incidents WHERE updated_ms >= ? AND (scanned_for IS NULL OR scanned_for <> COALESCE(last_updated, ''))
      ORDER BY updated_ms DESC, id ASC LIMIT ?`, [windowStartMs, limit]);
    return rows.map(r => ({
      id: String(r.id), number: n(r.number), type: n(r.type), status: n(r.status), priority: n(r.priority), score: n(r.score), host: s(r.host),
      endpointId: s(r.endpoint_id), created: s(r.created), lastUpdated: s(r.last_updated), updatedMs: Number(r.updated_ms),
    }));
  }

  async countPending(windowStartMs: number): Promise<number> {
    await this.ready;
    return Number((await this.get(`SELECT COUNT(*) AS n FROM rule_incidents WHERE updated_ms >= ? AND (scanned_for IS NULL OR scanned_for <> COALESCE(last_updated, ''))`, [windowStartMs]))?.n ?? 0);
  }

  /** The alerts of one incident were read (for lastUpdated `scannedFor`): its links replace the earlier ones. */
  async saveIncidentLinks(incidentId: string, scannedFor: string, links: RuleLinkInput[], alertsRead: number, alertsTotal: number, partial: boolean, atMs: number, owner?: string): Promise<void> {
    await this.ready;
    await this.tx(async () => {
      await this.checkLease(owner);
      await this.run('DELETE FROM rule_links WHERE incident_id = ?', [incidentId]);
      for (const l of links) {
        await this.run(`INSERT INTO rule_links (rule_id, incident_id, alerts, first_at, last_at, last_ms, rule_name, criteria, criteria_state, method)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, [l.ruleId, incidentId, l.alerts, l.firstAt, l.lastAt, l.lastMs, l.ruleName, l.criteria ? JSON.stringify(l.criteria) : null, l.criteriaState, l.method]);
      }
      await this.run('UPDATE rule_incidents SET scanned_for = ?, scanned_ms = ?, alerts_read = ?, alerts_total = ?, alerts_partial = ? WHERE id = ?',
        [scannedFor, atMs, alertsRead, alertsTotal, partial ? 1 : 0, incidentId]);
    });
  }

  /** Rules named exactly `name` (case-insensitive), else up to 5 whose name contains it (suggestions). */
  async findByName(name: string): Promise<{ exact: Array<{ id: string; name: string }>; similar: Array<{ id: string; name: string }> }> {
    await this.ready;
    const k = nameKey(name);
    const exact = (await this.all('SELECT id, name FROM rules WHERE name_lc = ? ORDER BY id LIMIT 20', [k])).map(r => ({ id: String(r.id), name: String(r.name) }));
    const similar = exact.length ? [] : (await this.all('SELECT id, name FROM rules WHERE instr(name_lc, ?) > 0 ORDER BY name_lc LIMIT 5', [k])).map(r => ({ id: String(r.id), name: String(r.name) }));
    return { exact, similar };
  }

  /**
   * One stored incident (by console id or incident number) with the rules linked to it, strongest first. Local
   * only: an incident the lane has not stored (outside the window, or not scanned yet) answers incident null.
   */
  async incidentRules(ref: { id?: string | null; number?: number | null }, limit = 20): Promise<{
    incident: RuleIncidentMeta | null;
    rules: Array<{ ruleId: string; name: string | null; enabled: boolean | null; severity: number | null; alerts: number; lastAt: string | null; methods: RuleLinkMethod[] }>;
    /** Every rule linked to the incident (rules holds at most `limit`). */
    total: number;
  }> {
    await this.ready;
    const r = ref.id
      ? await this.get('SELECT * FROM rule_incidents WHERE id = ?', [ref.id])
      : typeof ref.number === 'number' ? await this.get('SELECT * FROM rule_incidents WHERE number = ? ORDER BY updated_ms DESC LIMIT 1', [ref.number]) : undefined;
    if (!r) return { incident: null, rules: [], total: 0 };
    const incident: RuleIncidentMeta = {
      id: String(r.id), number: n(r.number), type: n(r.type), status: n(r.status), priority: n(r.priority), score: n(r.score),
      host: s(r.host), endpointId: s(r.endpoint_id), created: s(r.created), lastUpdated: s(r.last_updated), updatedMs: Number(r.updated_ms),
    };
    const [rows, count] = await Promise.all([
      this.all(`SELECT l.rule_id, l.alerts, l.last_at, l.methods, COALESCE(r.name, l.rule_name) AS name, r.enabled, r.severity
        FROM (${ALL_LINKS}) l LEFT JOIN rules r ON r.id = l.rule_id WHERE l.incident_id = ? ORDER BY l.alerts DESC, l.rule_id ASC LIMIT ?`, [incident.id, limit]),
      this.get(`SELECT COUNT(*) AS n FROM (${ALL_LINKS}) l WHERE l.incident_id = ?`, [incident.id]),
    ]);
    return {
      incident,
      total: Number(count?.n ?? 0),
      rules: rows.map(x => ({
        ruleId: String(x.rule_id), name: s(x.name), enabled: x.enabled === null || x.enabled === undefined ? null : Number(x.enabled) === 1,
        severity: n(x.severity), alerts: Number(x.alerts ?? 0), lastAt: s(x.last_at),
        methods: (s(x.methods) ?? '').split(',').filter(Boolean) as RuleLinkMethod[],
      })),
    };
  }

  /** nameKey(rule name) → rule ids, for the alert-name fallback. */
  async ruleNameMap(): Promise<Map<string, string[]>> {
    await this.ready;
    const m = new Map<string, string[]>();
    for (const r of await this.all('SELECT id, name FROM rules')) {
      const k = nameKey(String(r.name));
      if (!k) continue;
      m.set(k, [...(m.get(k) ?? []), String(r.id)]);
    }
    return m;
  }

  /** When the rule was last seen in a complete list read and last read through the per-rule incident filter. */
  async ruleRefresh(id: string): Promise<{ listedAt: string | null; filterAt: string | null } | null> {
    await this.ready;
    const r = await this.get('SELECT seen_ms, filter_ms FROM rules WHERE id = ?', [id]);
    if (!r) return null;
    const iso = (v: unknown) => (v === null || v === undefined ? null : new Date(Number(v)).toISOString());
    return { listedAt: iso(r.seen_ms), filterAt: iso(r.filter_ms) };
  }

  /** Rules whose per-rule incident filter read is oldest (never read first), at most `limit`, none read since `before`. */
  async rulesForFilter(limit: number, beforeMs: number): Promise<string[]> {
    await this.ready;
    const rows = await this.all('SELECT id FROM rules WHERE filter_ms IS NULL OR filter_ms < ? ORDER BY COALESCE(filter_ms, 0) ASC, id ASC LIMIT ?', [beforeMs, limit]);
    return rows.map(r => String(r.id));
  }

  /**
   * The console's per-rule incident filter answered `incidentIds` for rule `ruleId`. A complete read replaces the rule's
   * earlier filter links; a read stopped at the page cap only adds (links it did not reach stay until they leave the window).
   */
  async saveFilterLinks(ruleId: string, incidentIds: string[], atMs: number, complete = true, owner?: string): Promise<void> {
    await this.ready;
    await this.tx(async () => {
      await this.checkLease(owner);
      if (complete) await this.run('DELETE FROM rule_filter_links WHERE rule_id = ?', [ruleId]);
      for (const id of new Set(incidentIds)) await this.run('INSERT OR REPLACE INTO rule_filter_links (rule_id, incident_id, seen_ms) VALUES (?, ?, ?)', [ruleId, id, atMs]);
      await this.run('UPDATE rules SET filter_ms = ? WHERE id = ?', [atMs, ruleId]);
    });
  }

  /** Incidents (and their links) last updated before the window. */
  async pruneIncidents(windowStartMs: number, owner?: string): Promise<number> {
    await this.ready;
    return this.tx(async () => {
      await this.checkLease(owner);
      await this.run('DELETE FROM rule_links WHERE incident_id IN (SELECT id FROM rule_incidents WHERE updated_ms < ?)', [windowStartMs]);
      await this.run('DELETE FROM rule_filter_links WHERE incident_id IN (SELECT id FROM rule_incidents WHERE updated_ms < ?)', [windowStartMs]);
      return (await this.run('DELETE FROM rule_incidents WHERE updated_ms < ?', [windowStartMs])).changes;
    });
  }

  async scanCounts(windowStartMs: number): Promise<{ incidents: number; scanned: number; pending: number; links: number; linkedIncidents: number }> {
    await this.ready;
    const r = await this.get(`SELECT COUNT(*) AS incidents,
      SUM(CASE WHEN scanned_for IS NOT NULL AND scanned_for = COALESCE(last_updated, '') THEN 1 ELSE 0 END) AS scanned
      FROM rule_incidents WHERE updated_ms >= ?`, [windowStartMs]);
    const l = await this.get(`SELECT COUNT(*) AS links, COUNT(DISTINCT l.incident_id) AS inc FROM (${ALL_LINKS}) l JOIN rule_incidents i ON i.id = l.incident_id WHERE i.updated_ms >= ?`, [windowStartMs]);
    const incidents = Number(r?.incidents ?? 0), scanned = Number(r?.scanned ?? 0);
    return { incidents, scanned, pending: incidents - scanned, links: Number(l?.links ?? 0), linkedIncidents: Number(l?.inc ?? 0) };
  }

  // ---------------------------------------------------------------- lane

  async getLane(): Promise<RulesLaneState> {
    await this.ready;
    const r = (await this.get('SELECT * FROM rules_lane WHERE id = 1')) ?? {};
    const src = s(r.rules_source);
    return {
      claimOwner: s(r.claim_owner), claimedAt: s(r.claimed_at), tickedAt: s(r.ticked_at), lastStartedAt: s(r.last_started_at),
      lastFinishedAt: s(r.last_finished_at), requestedAt: s(r.requested_at),
      rulesSource: src === 'console' || src === 'public-api' ? src : null, rulesState: s(r.rules_state) as RulesPartState, rulesMessage: s(r.rules_message),
      rulesOkAt: s(r.rules_ok_at), rulesAt: s(r.rules_at), rulesError: s(r.rules_error), rulesFailures: Number(r.rules_failures ?? 0),
      rulesNextAt: s(r.rules_next_at), rulesTotal: n(r.rules_total), rulesMs: n(r.rules_ms),
      linksState: s(r.links_state) as RulesPartState, linksMessage: s(r.links_message), linksOkAt: s(r.links_ok_at), linksAt: s(r.links_at),
      linksError: s(r.links_error), linksFailures: Number(r.links_failures ?? 0), linksNextAt: s(r.links_next_at), linksMs: n(r.links_ms),
      linksPages: n(r.links_pages), linksAlertReads: n(r.links_alert_reads), linksComplete: Number(r.links_complete ?? 0) === 1,
      linksOldest: s(r.links_oldest), linksWindowDays: n(r.links_window_days),
    };
  }

  /** Save lane state: with owner only while that claim is held (release frees it); without owner unconditionally. */
  async patchLane(owner: string | null, patch: Partial<RulesLaneState>, release = false): Promise<void> {
    await this.ready;
    const sets = release ? ['claim_owner = NULL', 'claimed_at = NULL'] : [];
    const vals: unknown[] = [];
    for (const [k, v] of Object.entries(patch)) {
      if (!LANE_COLS[k] || v === undefined) continue;
      sets.push(`${LANE_COLS[k]} = ?`);
      vals.push(typeof v === 'boolean' ? (v ? 1 : 0) : v);
    }
    if (!sets.length) return;
    await this.run(`UPDATE rules_lane SET ${sets.join(', ')} WHERE id = 1${owner ? ' AND claim_owner = ?' : ''}`, owner ? [...vals, owner] : vals);
  }

  async claimLane(owner: string, atIso: string, staleBeforeIso: string): Promise<boolean> {
    await this.ready;
    const res = await this.run(
      `UPDATE rules_lane SET claim_owner = ?, claimed_at = ?, last_started_at = ?
       WHERE id = 1 AND (claim_owner IS NULL OR claim_owner = ? OR claimed_at IS NULL OR claimed_at < ?)`,
      [owner, atIso, atIso, owner, staleBeforeIso],
    );
    return res.changes > 0;
  }

  /** false: the claim is no longer ours (the run must stop writing). */
  async heartbeatLane(owner: string, atIso: string): Promise<boolean> {
    await this.ready;
    return (await this.run('UPDATE rules_lane SET claimed_at = ? WHERE id = 1 AND claim_owner = ?', [atIso, owner])).changes > 0;
  }

  async tickLane(atIso: string): Promise<void> {
    await this.ready;
    await this.run('UPDATE rules_lane SET ticked_at = ? WHERE id = 1', [atIso]);
  }

  /** The page asked for a re-read (kept as is while one is already pending). */
  async requestRefresh(atIso: string): Promise<void> {
    await this.ready;
    await this.run(
      `UPDATE rules_lane SET requested_at = ? WHERE id = 1 AND (requested_at IS NULL OR (last_started_at IS NOT NULL AND requested_at <= last_started_at))`,
      [atIso],
    );
  }

  close(): Promise<void> {
    const db = this.db;
    if (!db) return Promise.resolve();
    this.db = null;
    return new Promise((resolve, reject) => db.close(err => (err ? reject(err) : resolve())));
  }
}
