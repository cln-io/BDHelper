/**
 * The staged checklist behind GET /api/diagnose. Each stage mirrors one HAR-validated browser
 * request (see har-expectations.ts) and reports machine-readable pass/fail + key observed fields.
 */
import crypto from 'crypto';
import {
  buildIncidentIdPayload,
  buildIncidentsPayload,
  buildNirvanaPayload,
  buildQuarantinePayload,
  buildStorageLimitPayload,
  buildTasksPayload,
  resolveWsUrls,
  WS_PATH,
} from './payloads.js';
import { DiagnoseContext, secondary, SecondaryCall, StageDef, StageOutcome } from './runner.js';
import { BROWSER_UA, RpcTrace } from './transport.js';
import { CookieMode, runWsProbe } from './ws-probe.js';

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : undefined;
}

/** `result` of a successful rpc envelope, else undefined. */
export function resultOf(trace: RpcTrace): unknown {
  if (trace.classification.kind !== 'result') return undefined;
  return asObj(trace.parsed)?.result;
}

function countBy<T>(items: T[], key: (t: T) => unknown): Record<string, number> {
  const out: Record<string, number> = {};
  for (const it of items) {
    const k = String(key(it));
    out[k] = (out[k] ?? 0) + 1;
  }
  return out;
}

function dataArray(result: unknown): Obj[] | undefined {
  const r = asObj(result);
  if (r && Array.isArray(r.data)) return r.data as Obj[];
  if (Array.isArray(result)) return result as Obj[];
  return undefined;
}

export type SessionClass = 'none' | 'pending2fa' | 'ok' | 'unknown';

/** getUserInfo answers: result:null (logged out) / exception code 9 (2FA pending) / user object (logged in). */
export function classifySession(trace: RpcTrace): SessionClass {
  const c = trace.classification;
  if (c.kind === 'exception' && (c.code === 9 || /WaitingForTwoFactor/i.test(c.exceptionType ?? ''))) return 'pending2fa';
  if (c.kind === 'result') {
    const r = resultOf(trace);
    if (r === null) return 'none';
    if (asObj(r)) return 'ok';
  }
  return 'unknown';
}

function needSession(ctx: DiagnoseContext): StageOutcome | null {
  if (!ctx.client.getCsrfToken()) {
    return {
      status: 'skip',
      hint: 'No csrfToken in the client (login skipped or failed). Fix the login stage first, or run with ?login=true.',
      observed: { csrfTokenPresent: false, isAuthenticated: ctx.client.isAuthenticated() },
    };
  }
  return null;
}

function rpcFailHint(trace: RpcTrace, what: string): string {
  const c = trace.classification;
  if (c.kind === 'transport_error') return `${what}: network/TLS error before any HTTP answer (${c.message}). Check BITDEFENDER_BASE_URL, DNS, proxy, TLS trust (NODE_EXTRA_CA_CERTS, or BITDEFENDER_TLS_INSECURE=true as a last resort).`;
  if (c.kind === 'http_error') return `${what}: HTTP ${trace.response?.status}. 401/403 usually means missing/expired session or csrfToken.`;
  if (c.kind === 'non_json') return `${what}: response was not JSON (HTML login page or proxy page?). See response.body.`;
  if (c.kind === 'exception') return `${what}: server raised ${c.exceptionType ?? 'an exception'} (code ${String(c.code)}): ${c.message ?? ''}`;
  return `${what}: unexpected envelope; compare response.body with GET /api/diagnose/har-expectations.`;
}

// ---------------------------------------------------------------------------

const productInfo: StageDef = {
  id: 'product_info',
  title: 'SecurityManager.getProductInfo (anonymous)',
  async run(ctx) {
    const t = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getProductInfo', jar: 'anon' });
    const r = asObj(resultOf(t));
    const url = typeof r?.microservicesUrl === 'string' ? r.microservicesUrl : undefined;
    if (url) ctx.state.microservicesUrl = url;
    const ok = Boolean(url && /^https?:\/\//.test(url));
    return {
      status: ok ? 'pass' : 'fail',
      trace: t,
      observed: { microservicesUrl: url ?? null, productType: r?.productType, status: r?.status, setCookieNames: t.response?.setCookieNames ?? [] },
      hint: ok ? '' : rpcFailHint(t, 'getProductInfo'),
    };
  },
};

const captcha: StageDef = {
  id: 'captcha',
  title: 'SecurityManager.getLoginFormCaptcha (anonymous)',
  async run(ctx) {
    const t = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getLoginFormCaptcha', jar: 'anon' });
    const r = resultOf(t);
    const ok = t.classification.kind === 'result' && r === null;
    return {
      status: ok ? 'pass' : 'fail',
      trace: t,
      observed: { resultIsNull: r === null, resultType: r === null ? 'null' : typeof r },
      hint: ok
        ? 'result:null is a SUCCESS here; a client that treats result:null as "session expired" is wrong (MASTER-REPORT A3).'
        : t.classification.kind === 'result'
          ? 'A captcha is being demanded (too many failed logins?). Automated login will fail until it clears.'
          : rpcFailHint(t, 'getLoginFormCaptcha'),
    };
  },
};

const authKey: StageDef = {
  id: 'auth_key',
  title: 'SecurityManager.getAuthenticationKey (anonymous)',
  async run(ctx) {
    const t = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getAuthenticationKey', jar: 'anon' });
    const r = resultOf(t);
    const pem = typeof r === 'string' ? r : undefined;
    let modulusBits: number | undefined;
    let parseError: string | undefined;
    if (pem) {
      try {
        modulusBits = crypto.createPublicKey(pem).asymmetricKeyDetails?.modulusLength;
      } catch (e) {
        parseError = e instanceof Error ? e.message : String(e);
      }
    }
    const body = asObj(t.parsed);
    const ok = Boolean(pem && pem.includes('BEGIN PUBLIC KEY') && !parseError);
    return {
      status: ok ? 'pass' : 'fail',
      trace: t,
      observed: {
        isPem: Boolean(pem?.includes('BEGIN PUBLIC KEY')),
        pemLength: pem?.length ?? 0,
        modulusBits: modulusBits ?? null,
        parseError: parseError ?? null,
        hasHashField: Boolean(body && ('hash' in body || (asObj(body.result) && 'hash' in (body.result as Obj)))),
      },
      hint: ok
        ? 'No `hash` field exists; the browser RSA-encrypts userName+password with this key (isPasswordEncrypted/isUsernameEncrypted:true).'
        : rpcFailHint(t, 'getAuthenticationKey'),
    };
  },
};

const sessionProbe: StageDef = {
  id: 'session_probe',
  title: 'SecurityManager.getUserInfo: anonymous jar vs client jar (before login)',
  async run(ctx) {
    const anon = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getUserInfo', jar: 'anon' });
    const cli = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getUserInfo', jar: 'client', csrf: false });
    const anonState = classifySession(anon);
    const clientState = classifySession(cli);
    let probe: unknown = null;
    let probeError: string | undefined;
    try {
      probe = await ctx.client.probeSession();
    } catch (e) {
      probeError = e instanceof Error ? e.message : String(e);
    }
    ctx.state.preLoginSession = clientState;
    const ok = anonState !== 'unknown' && clientState !== 'unknown';
    const r = asObj(resultOf(cli));
    const profile = asObj(r?.profile);
    return {
      status: ok ? 'pass' : 'fail',
      trace: cli,
      extra: [secondary('getUserInfo with fresh anonymous cookies', anon, 600)],
      observed: {
        anonymous: anonState,
        client: clientState,
        clientIsAuthenticatedFlag: ctx.client.isAuthenticated(),
        clientCookieNames: Object.keys(ctx.client.getCookies()),
        clientCsrfTokenLength: ctx.client.getCsrfToken()?.length ?? 0,
        clientProbeSession: probe ?? (ctx.client.has('probeSession') ? null : 'n/a (client has no probeSession)'),
        ...(probeError ? { clientProbeSessionError: probeError } : {}),
        userResultKeys: r ? Object.keys(r).slice(0, 40) : null,
        sessionTimeout: profile?.sessionTimeout ?? null,
      },
      hint: !ok
        ? 'getUserInfo returned something other than null / code-9 / user object; see response.body.'
        : ctx.client.isAuthenticated() && clientState !== 'ok'
          ? 'MISMATCH: client says authenticated but the server says the session is not OK -> stale session; re-login needed (try ?login=force).'
          : '',
    };
  },
};

const login: StageDef = {
  id: 'login',
  title: 'Client login (ensureSession() / authenticate()) and post-login verification',
  timeoutMs: 60000,
  async run(ctx) {
    const mode = (ctx.query.login ?? 'true').toLowerCase();
    if (mode === 'false' || mode === '0' || mode === 'no') {
      return { status: 'skip', hint: 'login skipped by ?login=false', observed: { clientCsrfTokenLength: ctx.client.getCsrfToken()?.length ?? 0 } };
    }
    const force = mode === 'force';
    const cookiesBefore = Object.keys(ctx.client.getCookies());
    const t0 = Date.now();
    const run = await ctx.client.withLoginTrace(() => ctx.client.ensureSession(force));
    const loginMs = Date.now() - t0;
    const cookies = ctx.client.getCookies();
    ctx.redactor.addCookies(cookies);
    const csrf = ctx.client.getCsrfToken();
    ctx.redactor.addSecret(csrf);
    const methods = run.trace.map((e) => e.method ?? '?');
    let path: string;
    if (run.error) path = 'error';
    else if (methods.includes('submitTwoFactorCode')) path = '2fa_submitted';
    else if (methods.includes('authenticate')) path = 'direct_user_object (no 2FA; remembered deviceId?)';
    else if (run.value && (run.value as { via?: string }).via === 'already_authenticated') path = 'reused_existing_session (no RPC)';
    else path = run.traced ? 'reused_existing_session' : 'unknown (client makeRequest not traceable)';
    const authEntry = run.trace.find((e) => e.method === 'authenticate');

    const verify = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getUserInfo', jar: 'client', csrf: false });
    const after = classifySession(verify);
    let probe: unknown = null;
    try {
      probe = await ctx.client.probeSession();
    } catch {
      probe = 'probeSession threw';
    }
    const ok = !run.error && after === 'ok' && Boolean(csrf);
    const via = (run.value as { via?: string } | undefined)?.via ?? null;
    const err = run.error instanceof Error ? `${run.error.name}: ${run.error.message}` : run.error ? String(run.error) : null;
    let hint = '';
    if (err && /2FA not triggered/i.test(err)) hint = 'Server skipped 2FA (remembered deviceId) but the client insists on code 9 -> client bug (report-auth M5).';
    else if (err) hint = 'Login threw; see observed.error and observed.loginTrace (which RPC failed and how).';
    else if (after !== 'ok') hint = `Login returned but getUserInfo with the client cookies says "${after}" -> cookies not stored/forwarded or session immediately invalidated.`;
    else if (!csrf) hint = 'Logged in but the client has no csrfToken -> model calls will fail. Field name of the token in the response is unconfirmed.';
    if (authEntry && authEntry.responseType === 'exception' && authEntry.code !== 9) hint += ` authenticate raised ${authEntry.exceptionType} (code ${String(authEntry.code)}): wrong credentials or plaintext/encrypted mismatch.`;
    return {
      status: ok ? 'pass' : 'fail',
      trace: verify,
      observed: {
        via,
        path,
        loginMs,
        error: err,
        loginTraceAvailable: run.traced,
        loginTrace: run.trace,
        cookieNamesBefore: cookiesBefore,
        cookieNamesAfter: Object.keys(cookies),
        csrfTokenPresent: Boolean(csrf),
        csrfTokenLength: csrf?.length ?? 0,
        sessionAfter: after,
        clientProbeSession: probe,
        clientCapabilities: ctx.client.capabilities(),
      },
      hint,
    };
  },
};

const networkRoot: StageDef = {
  id: 'network_root',
  title: 'ProtectedEntitiesEPS.getRoot (CCORE/model) -> nodeId / companyId',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const t = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'getRoot', data: {}, jar: 'client' });
    const r = asObj(resultOf(t));
    const id = typeof r?._id === 'string' ? r._id : undefined;
    if (id) {
      ctx.state.rootId = id;
      ctx.state.companyId = id;
    }
    return {
      status: id ? 'pass' : 'fail',
      trace: t,
      observed: { rootId: id ?? null, name: r?.name, type: r?.type, parentCompany: r?.company },
      hint: id ? '' : rpcFailHint(t, 'getRoot'),
    };
  },
};

function summariseEntity(e: Obj): Obj {
  const s = asObj(e.specifics) ?? {};
  return {
    name: e.name,
    protectedEntityId: e._id,
    type: e.type,
    endpointId: s.endpointId,
    isOnline: s.isOnline,
    lastSync: s.lastSync,
    powerState: s.powerState,
    hasRemoteAccess: s.hasRemoteAccess,
    isManaged: s.isManaged,
    operatingSystem: s.operatingSystem,
    operatingSystemVersion: s.operatingSystemVersion,
    fqdn: s.fqdn,
  };
}

const devicesCeps: StageDef = {
  id: 'devices_ceps',
  title: 'ProtectedEntitiesEPS.readRecordsNirvana on CEPS/model (+ CCORE/model comparison)',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const rootId = ctx.state.rootId as string | undefined;
    if (!rootId) return { status: 'skip', hint: 'network_root did not yield a nodeId.' };
    const data = buildNirvanaPayload(rootId, { limit: 5 });
    const t = await ctx.rpc({ service: 'CEPS', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', data, jar: 'client' });
    const c = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', data, jar: 'client' });
    const items = dataArray(resultOf(t));
    const cItems = dataArray(resultOf(c));
    const withOnline = items?.filter((i) => typeof asObj(i.specifics)?.isOnline === 'boolean').length ?? 0;
    const ok = Boolean(items) && (items!.length === 0 || withOnline === items!.length);
    return {
      status: ok ? 'pass' : 'fail',
      trace: t,
      extra: [secondary('same payload on CCORE/model', c, 800)],
      observed: {
        total: asObj(resultOf(t))?.total ?? null,
        count: items?.length ?? null,
        itemsWithSpecificsIsOnline: withOnline,
        items: (items ?? []).map(summariseEntity),
        firstItemSpecificsKeys: items?.[0] ? Object.keys(asObj(items[0].specifics) ?? {}) : null,
        ccoreVariant: {
          accepted: Boolean(cItems),
          rpc: c.classification,
          count: cItems?.length ?? null,
          total: asObj(resultOf(c))?.total ?? null,
        },
      },
      hint: !items
        ? rpcFailHint(t, 'readRecordsNirvana on CEPS') + ' (Captures only ever sent a name filter; filter:[] may be refused -> try ?host=NAME.)'
        : items.length === 0
          ? 'CEPS answered but 0 devices; filter:[] might not list everything. Run device_resolve with ?host=NAME.'
          : cItems
            ? 'CCORE also routes readRecordsNirvana.'
            : 'CCORE does NOT route readRecordsNirvana -> any code posting it to CCORE/model is broken (MASTER-REPORT A5).',
    };
  },
};

const deviceResolve: StageDef = {
  id: 'device_resolve',
  title: 'Name-filtered readRecordsNirvana (?host=NAME)',
  async run(ctx) {
    const host = ctx.query.host;
    if (!host) return { status: 'skip', hint: 'Pass ?host=<hostname> to resolve a device (prefix match, as in the console).' };
    const skip = needSession(ctx);
    if (skip) return skip;
    const rootId = ctx.state.rootId as string | undefined;
    if (!rootId) return { status: 'skip', hint: 'network_root did not yield a nodeId.' };
    const t = await ctx.rpc({ service: 'CEPS', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', data: buildNirvanaPayload(rootId, { name: host }), jar: 'client' });
    const items = dataArray(resultOf(t)) ?? [];
    const matches = items.map(summariseEntity);
    const exact = matches.find((m) => typeof m.name === 'string' && m.name.toLowerCase() === host.toLowerCase());
    const chosen = exact ?? (matches.length === 1 ? matches[0] : undefined);
    if (chosen && typeof chosen.endpointId === 'string') ctx.state.resolvedEndpointId = chosen.endpointId;
    return {
      status: matches.length > 0 ? 'pass' : 'fail',
      trace: t,
      observed: {
        query: host,
        total: asObj(resultOf(t))?.total ?? null,
        matchCount: matches.length,
        exactMatch: Boolean(exact),
        chosen: chosen ?? null,
        matches: matches.slice(0, 20),
      },
      hint:
        matches.length === 0
          ? t.classification.kind === 'result'
            ? 'No match. The server does a case-insensitive PREFIX match on name: a substring from the middle returns 0.'
            : rpcFailHint(t, 'readRecordsNirvana(name)')
          : chosen
            ? `Use endpointId ${String(chosen.endpointId)} for ws_handshake (?endpoint=auto or the id).`
            : 'Several prefix matches and none exact; pass the full hostname.',
    };
  },
};

const incidentsList: StageDef = {
  id: 'incidents_list',
  title: 'UnifiedIncidents.readRecords (CCORE/model) + status 3 vs 4 probe',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const t = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'UnifiedIncidents', method: 'readRecords', data: buildIncidentsPayload([1, 2, 3, 4], 5), jar: 'client' });
    const items = dataArray(resultOf(t));
    const extra: SecondaryCall[] = [];
    const statusProbe: Obj = {};
    for (const st of [3, 4]) {
      const p = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'UnifiedIncidents', method: 'readRecords', data: buildIncidentsPayload([st], 1), jar: 'client' });
      extra.push(secondary(`status [${st}] limit 1`, p, 400));
      const rec = dataArray(resultOf(p))?.[0];
      statusProbe[`status${st}`] = { total: asObj(resultOf(p))?.total ?? null, number: rec?.number ?? null, status: rec?.status ?? null, type: rec?.type ?? null, _id: rec?._id ?? null, created: rec?.created ?? null };
    }
    if (items) ctx.state.incidents = items.map((i) => ({ _id: i._id, type: i.type, number: i.number }));
    return {
      status: items ? 'pass' : 'fail',
      trace: t,
      extra,
      observed: {
        total: asObj(resultOf(t))?.total ?? null,
        count: items?.length ?? null,
        typeDistribution: items ? countBy(items, (i) => i.type) : null,
        statusDistribution: items ? countBy(items, (i) => i.status) : null,
        firstRecordKeys: items?.[0] ? Object.keys(items[0]) : null,
        sample: (items ?? []).map((i) => ({ _id: i._id, number: i.number, type: i.type, status: i.status, score: i.score, created: i.created })),
        statusProbe,
      },
      hint: items
        ? 'UI CHECK: open incident #statusProbe.status3.number and #statusProbe.status4.number in the console and report which shows "Closed" and which "False positive".'
        : rpcFailHint(t, 'UnifiedIncidents.readRecords'),
    };
  },
};

const incidentDetail: StageDef = {
  id: 'incident_detail',
  title: 'Type-aware incident detail RPCs (?incident=<_id>|auto)',
  async run(ctx) {
    let id = ctx.query.incident;
    if (!id) return { status: 'skip', hint: 'Pass ?incident=<_id> (or ?incident=auto to use the first incident from incidents_list).' };
    const skip = needSession(ctx);
    if (skip) return skip;
    const known = (ctx.state.incidents as Obj[] | undefined) ?? [];
    if (id === 'auto') {
      const first = known[0];
      if (!first || typeof first._id !== 'string') return { status: 'skip', hint: 'incidents_list produced no incident to pick.' };
      id = first._id;
    }
    const qType = ctx.query.incidentType ? Number(ctx.query.incidentType) : undefined;
    const type = qType ?? (known.find((k) => k._id === id)?.type as number | undefined);
    const calls: Array<{ action: string; method: string; counts: boolean }> = [];
    if (type === 1 || type === undefined) {
      calls.push({ action: 'XdrAlerts', method: 'getAlertsForIncident', counts: true });
      calls.push({ action: 'XdrNodes', method: 'getNodesForIncident', counts: true });
      calls.push({ action: 'XdrRisks', method: 'getXdrRisksSummary', counts: true });
    }
    if (type === 2 || type === undefined) {
      calls.push({ action: 'EdrNodes', method: 'getNodesForIncident', counts: type === 2 });
      calls.push({ action: 'EdrNodes', method: 'readRecords', counts: false });
    }
    const results: Obj[] = [];
    const extra: SecondaryCall[] = [];
    let primary: RpcTrace | undefined;
    let allOk = true;
    for (const c of calls) {
      const t = await ctx.rpc({ service: 'CCORE', kind: 'model', action: c.action, method: c.method, data: buildIncidentIdPayload(id), jar: 'client' });
      const r = resultOf(t);
      const ro = asObj(r);
      const arrays: Obj = {};
      if (ro) for (const [k, v] of Object.entries(ro)) if (Array.isArray(v)) arrays[k] = v.length;
      results.push({ call: `${c.action}.${c.method}`, countsTowardPass: c.counts, rpc: t.classification, resultTopKeys: ro ? Object.keys(ro) : null, arrayLengths: arrays });
      if (c.counts && t.classification.kind !== 'result') allOk = false;
      if (!primary) primary = t;
      else extra.push(secondary(`${c.action}.${c.method}`, t, 600));
    }
    return {
      status: allOk ? 'pass' : 'fail',
      trace: primary,
      extra,
      observed: { incidentId: id, incidentType: type ?? 'unknown (ran both XDR and EDR calls)', calls: results },
      hint: type === undefined ? 'Type unknown: pass &incidentType=1|2 or use an incident from incidents_list.' : allOk ? '' : 'A type-appropriate call failed; see observed.calls[].rpc.',
    };
  },
};

const quarantineList: StageDef = {
  id: 'quarantine_list',
  title: 'QuarantineEndpoints.readRecords on CloudEndpoints/model (+ CCORE comparison)',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const data = buildQuarantinePayload(new Date());
    const t = await ctx.rpc({ service: 'CloudEndpoints', kind: 'model', action: 'QuarantineEndpoints', method: 'readRecords', data, jar: 'client' });
    const c = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'QuarantineEndpoints', method: 'readRecords', data, jar: 'client' });
    const r = asObj(resultOf(t));
    const items = dataArray(r);
    const first = items?.[0];
    return {
      status: items ? 'pass' : 'fail',
      trace: t,
      extra: [secondary('same payload on CCORE/model', c, 800)],
      observed: {
        count: items?.length ?? null,
        total: r?.total ?? null,
        resultKeys: r ? Object.keys(r) : null,
        firstRecordKeys: first ? Object.keys(first) : null,
        firstSourceKeys: first ? Object.keys(asObj(first.source) ?? {}) : null,
        actionStatuses: items ? countBy(items, (i) => i.actionStatus) : null,
        withArchiveSpecifics: items?.filter((i) => i.archiveSpecifics).length ?? 0,
        ccoreVariant: { accepted: Boolean(dataArray(resultOf(c))), rpc: c.classification },
      },
      hint: items ? '' : rpcFailHint(t, 'QuarantineEndpoints.readRecords on CloudEndpoints'),
    };
  },
};

const tasksList: StageDef = {
  id: 'tasks_list',
  title: 'Tasks.readRecords on CloudEndpoints/model (7-day window)',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const t = await ctx.rpc({ service: 'CloudEndpoints', kind: 'model', action: 'Tasks', method: 'readRecords', data: buildTasksPayload(new Date()), jar: 'client' });
    const r = asObj(resultOf(t));
    const items = dataArray(r);
    return {
      status: items ? 'pass' : 'fail',
      trace: t,
      observed: {
        count: items?.length ?? null,
        total: r?.total ?? null,
        statuses: items ? countBy(items, (i) => i.status) : null,
        types: items ? countBy(items, (i) => i.type) : null,
        firstRecordKeys: items?.[0] ? Object.keys(items[0]) : null,
      },
      hint: items ? '' : rpcFailHint(t, 'Tasks.readRecords'),
    };
  },
};

const wsDiscovery: StageDef = {
  id: 'ws_discovery',
  title: 'Resolve the Socket.IO URL from microservicesUrl and check the wbs host answers',
  async run(ctx) {
    let ms = ctx.state.microservicesUrl as string | undefined;
    let t: RpcTrace | undefined;
    if (!ms) {
      t = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getProductInfo', jar: 'anon' });
      const r = asObj(resultOf(t));
      ms = typeof r?.microservicesUrl === 'string' ? r.microservicesUrl : undefined;
      if (ms) ctx.state.microservicesUrl = ms;
    }
    if (!ms) return { status: 'fail', trace: t, hint: 'No microservicesUrl from getProductInfo; BITDEFENDER_WS_URL fallback would be needed.' };
    let urls: ReturnType<typeof resolveWsUrls>;
    try {
      urls = resolveWsUrls(ms);
    } catch (e) {
      return { status: 'fail', observed: { microservicesUrl: ms, error: String(e) }, hint: 'microservicesUrl is not a valid URL.' };
    }
    ctx.state.wsUrls = urls;
    const probeUrl = `${urls.base}${WS_PATH}?EIO=4&transport=polling`;
    const t0 = Date.now();
    let reach: Obj;
    try {
      const res = await ctx.transport({
        method: 'GET',
        url: probeUrl,
        headers: { Origin: ctx.client.getBaseUrl(), 'User-Agent': BROWSER_UA, Accept: '*/*' },
        timeoutMs: 8000,
        tlsVerify: ctx.tlsVerify,
      });
      reach = { reachable: true, status: res.status, ms: Date.now() - t0, bodyPreview: res.bodyText.slice(0, 200) };
    } catch (e) {
      reach = { reachable: false, ms: Date.now() - t0, error: e instanceof Error ? e.message : String(e) };
    }
    const envWs = process.env.BITDEFENDER_WS_URL;
    return {
      status: reach.reachable ? 'pass' : 'fail',
      request: { method: 'GET', url: probeUrl },
      response: reach.reachable ? { status: reach.status as number, body: reach.bodyPreview } : null,
      observed: {
        microservicesUrl: ms,
        socketIoBase: urls.base,
        socketIoPath: WS_PATH,
        resolvedWss: urls.wss,
        envBITDEFENDER_WS_URL: envWs ?? null,
        envMatchesResolved: envWs ? envWs.replace(/\/$/, '') === urls.wss.replace(/\/$/, '') : null,
        reachability: reach,
      },
      hint: reach.reachable
        ? 'Host reachable (any HTTP status counts; polling may be refused, the browser uses transport=websocket).'
        : 'The wbs host is not reachable from the API server (DNS/firewall/proxy/TLS). The shell cannot work until this passes.',
    };
  },
};

const wsHandshake: StageDef = {
  id: 'ws_handshake',
  title: 'Socket.IO authenticate + stream-start with acks (?endpoint=<id>|auto&shell=true, or ?ws=auth)',
  timeoutMs: 30000,
  async run(ctx) {
    const shell = ctx.query.shell === 'true';
    const authOnly = ctx.query.ws === 'auth';
    let endpointId = ctx.query.endpoint;
    if (!(shell && endpointId) && !authOnly) {
      return { status: 'skip', hint: 'Opens a real remote shell: pass ?endpoint=<endpointId>&shell=true (endpoint=auto uses device_resolve). ?ws=auth tests only the WS authenticate ack.' };
    }
    const skip = needSession(ctx);
    if (skip) return skip;
    if (endpointId === 'auto') endpointId = ctx.state.resolvedEndpointId as string | undefined;
    if (shell && !endpointId) return { status: 'skip', hint: 'endpoint=auto but device_resolve resolved nothing (pass &host=NAME).' };
    const ms = ctx.state.microservicesUrl as string | undefined;
    if (!ms) return { status: 'skip', hint: 'No microservicesUrl (product_info / ws_discovery failed).' };
    const cookies = ctx.client.getCookies();
    ctx.redactor.addCookies(cookies);
    const report = await runWsProbe({
      microservicesUrl: ms,
      consoleBaseUrl: ctx.client.getBaseUrl(),
      cookies,
      csrfToken: ctx.client.getCsrfToken(),
      cookieMode: (ctx.query.cookies as CookieMode | undefined) ?? 'all',
      endpointId,
      startShell: shell && Boolean(endpointId),
      authCode: () => {
        const c = ctx.client.generateTotp();
        ctx.redactor.addSecret(c);
        return c;
      },
      collectMs: 3000,
      tlsVerify: ctx.tlsVerify,
    });
    return {
      status: report.ok ? 'pass' : 'fail',
      request: { method: 'WS', url: report.url.wss, cookieNames: report.cookieNamesSent, body: { authenticate: report.authenticate?.sent, streamStart: report.streamStart?.sent ?? null } },
      response: { status: report.connect.ok ? 101 : null, body: { authenticateAck: report.authenticate?.ack ?? null, streamStartAck: report.streamStart?.ack ?? null } },
      observed: report as unknown as Obj,
      hint: report.verdict.join(' | '),
    };
  },
};

const storageLimit: StageDef = {
  id: 'storage_limit',
  title: 'Company.getCompanyCentralizedStorageLimit {profile:"remoteAccess"}',
  async run(ctx) {
    const skip = needSession(ctx);
    if (skip) return skip;
    const companyId = ctx.state.companyId as string | undefined;
    if (!companyId) return { status: 'skip', hint: 'network_root did not yield a companyId.' };
    const t = await ctx.rpc({ service: 'CCORE', kind: 'model', action: 'Company', method: 'getCompanyCentralizedStorageLimit', data: buildStorageLimitPayload(companyId), jar: 'client' });
    const r = resultOf(t);
    const ok = typeof r === 'number';
    return {
      status: ok ? 'pass' : 'fail',
      trace: t,
      observed: { bytes: ok ? r : null, gib: ok ? Math.round(((r as number) / 1024 ** 3) * 100) / 100 : null, resultType: r === null ? 'null' : typeof r },
      hint: ok ? '' : rpcFailHint(t, 'getCompanyCentralizedStorageLimit'),
    };
  },
};

export const ALL_STAGES: StageDef[] = [
  productInfo,
  captcha,
  authKey,
  sessionProbe,
  login,
  networkRoot,
  devicesCeps,
  deviceResolve,
  incidentsList,
  incidentDetail,
  quarantineList,
  tasksList,
  wsDiscovery,
  wsHandshake,
  storageLimit,
];

/** `?only=a,b` / `?skip=a,b` selection; dependencies (login, network_root) are the caller's business. */
export function selectStages(query: Record<string, string | undefined>, all: StageDef[] = ALL_STAGES): StageDef[] {
  const only = query.only ? new Set(query.only.split(',').map((s) => s.trim())) : null;
  const skip = query.skip ? new Set(query.skip.split(',').map((s) => s.trim())) : null;
  return all.filter((s) => (!only || only.has(s.id)) && (!skip || !skip.has(s.id)));
}
