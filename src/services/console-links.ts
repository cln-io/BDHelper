/**
 * Links into the GravityZone console (read-only: a URL for a person to open, no console call).
 *
 * Incident page (read off the console's address bar with an incident open):
 * {console origin}/#!/incidents/{incident _id}, the 24-hex id, never the incident number. The template can be
 * overridden with CONSOLE_INCIDENT_URL (placeholders {base} = origin of BITDEFENDER_BASE_URL, {id} = the 24-hex id).
 *
 * Host (endpoint) page: {console origin}/#!/network/endpoint/{protectedEntityId}. The route is verified live
 * (2026-12-09: the address bar after opening an endpoint from Network shows #!/network/endpoint/<24-hex id>); that
 * the id is our protectedEntityId is inferred from the console's JavaScript (research HARs): on a cloud console the Network module
 * (pathToModule "/network") registers the route "/endpoint/:protectedEntityId", NavigationHelper
 * .navigateToNetworkAndShowDetailsPanel(id) navigates to "#!/network/endpoint/" + id with the grid row's _id
 * (the protected entity id, not the endpoint id), and the details panel then calls
 * ProtectedEntities.getEntityInfo {protectedEntityId}. An on-premises console uses /network/eps/endpoint/{id}
 * instead: CONSOLE_HOST_URL overrides the template ({base}, {id} = the 24-hex protectedEntityId).
 */

export const DEFAULT_CONSOLE_INCIDENT_TEMPLATE = '{base}/#!/incidents/{id}';
export const DEFAULT_CONSOLE_HOST_TEMPLATE = '{base}/#!/network/endpoint/{id}';

const OBJECT_ID = /^[0-9a-f]{24}$/i;

export interface ConsoleLinkConfig {
  /** BITDEFENDER_BASE_URL as configured (only its origin is used). */
  baseUrl: string;
  /** CONSOLE_INCIDENT_URL, or the default template. */
  incidentTemplate: string;
  /** CONSOLE_HOST_URL, or the default template (empty = the default). */
  hostTemplate?: string;
}

export function consoleLinkConfig(env: NodeJS.ProcessEnv = process.env): ConsoleLinkConfig {
  return {
    baseUrl: (env.BITDEFENDER_BASE_URL ?? '').trim(),
    incidentTemplate: (env.CONSOLE_INCIDENT_URL ?? '').trim() || DEFAULT_CONSOLE_INCIDENT_TEMPLATE,
    hostTemplate: (env.CONSOLE_HOST_URL ?? '').trim() || DEFAULT_CONSOLE_HOST_TEMPLATE,
  };
}

/** The http(s) origin of the console URL, or null. */
export function consoleOrigin(baseUrl: string): string | null {
  if (!baseUrl) return null;
  try {
    const u = new URL(baseUrl);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null;
  } catch {
    return null;
  }
}

/**
 * One console page from a template, or null: the id must be a 24-hex console id (a number or any other value
 * never becomes a link), the console origin must be known when the template uses {base}, and the result must be
 * an absolute http(s) URL without credentials of at most CONSOLE_URL_MAX_LENGTH characters.
 */
function buildFromTemplate(id: unknown, template: string, baseUrl: string): string | null {
  if (typeof id !== 'string' || !OBJECT_ID.test(id)) return null;
  // A template without the id would give every item the same page
  if (!template.includes('{id}')) return null;
  const needsBase = template.includes('{base}');
  const base = consoleOrigin(baseUrl);
  if (needsBase && !base) return null;
  const out = template.split('{base}').join(base ?? '').split('{id}').join(id.toLowerCase());
  // Spelled as an absolute http(s) URL (not "https:host/..." that URL() would repair), as the dashboard checks it
  if (!/^https?:\/\//i.test(out)) return null;
  let href: string;
  try {
    const u = new URL(out);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (u.username || u.password) return null;
    href = u.href;
  } catch {
    return null;
  }
  // Bounded: tool answers carry up to 50 of these within their 25 KB budget, and budget cuts never shorten one
  return href.length <= CONSOLE_URL_MAX_LENGTH ? href : null;
}

/** The console page of one incident (24-hex incident _id), or null. */
export function buildConsoleIncidentUrl(id: unknown, cfg: ConsoleLinkConfig): string | null {
  return buildFromTemplate(id, cfg.incidentTemplate || DEFAULT_CONSOLE_INCIDENT_TEMPLATE, cfg.baseUrl);
}

/** The console page of one host (24-hex protectedEntityId, never the endpointId or a name), or null. */
export function buildConsoleHostUrl(protectedEntityId: unknown, cfg: ConsoleLinkConfig): string | null {
  return buildFromTemplate(protectedEntityId, cfg.hostTemplate || DEFAULT_CONSOLE_HOST_TEMPLATE, cfg.baseUrl);
}

/**
 * One policy's page in the console: {console origin}/#!/policies/edit/{24-hex policy id}/policy/details, read off the
 * address bar of a live cloud console (2026-12-10) with a policy open. The page is the policy EDITOR: a person opens it
 * to read, never to Save from a link given here. Same id and URL rules as the other links. No override template: the
 * on-premises route (/policies/endpoints/edit/<id> in the console's JavaScript) is not verified.
 */
export const CONSOLE_POLICY_TEMPLATE = '{base}/#!/policies/edit/{id}/policy/details';

/** The console page of one policy (24-hex policy id), or null. */
export function buildConsolePolicyUrl(policyId: unknown, cfg: Pick<ConsoleLinkConfig, 'baseUrl'>): string | null {
  return buildFromTemplate(policyId, CONSOLE_POLICY_TEMPLATE, cfg.baseUrl);
}

/**
 * The console's Risk management pages: static routes read off the console's address bar (live, 2026-12-10). No id in
 * them: a link opens the grid, never one row (the console's per-row route was not seen).
 */
export const CONSOLE_RISK_ROUTES = {
  finding: '#!/risk-management-findings',
  resource: '#!/risk-management-resources',
  account_risk: '#!/risk-management-account-risks',
  account: '#!/risk-management-accounts',
  vulnerability: '#!/risk-management-vulnerabilities',
} as const;
export type ConsoleRiskPage = keyof typeof CONSOLE_RISK_ROUTES;

/** One Risk management page of the console (a fixed route on the console origin), or null without a usable console URL. */
export function buildConsoleRiskPageUrl(page: ConsoleRiskPage, cfg: Pick<ConsoleLinkConfig, 'baseUrl'>): string | null {
  const route = Object.prototype.hasOwnProperty.call(CONSOLE_RISK_ROUTES, page) ? CONSOLE_RISK_ROUTES[page] : null;
  const base = consoleOrigin(cfg.baseUrl);
  if (!route || !base) return null;
  try {
    const u = new URL(`${base}/${route}`);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return null;
    return u.href.length <= CONSOLE_URL_MAX_LENGTH ? u.href : null;
  } catch {
    return null;
  }
}

/**
 * The console's Tasks page (Network > Tasks): a static route read off the address bar of the live console
 * (2026-12-10). No per-task route was seen: a link opens the task grid.
 */
export const CONSOLE_TASKS_ROUTE = '#!/tasks';

/** {console origin}/#!/tasks, or null without a usable console URL. */
export function buildConsoleTasksUrl(cfg: Pick<ConsoleLinkConfig, 'baseUrl'>): string | null {
  const base = consoleOrigin(cfg.baseUrl);
  if (!base) return null;
  try {
    const u = new URL(`${base}/${CONSOLE_TASKS_ROUTE}`);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return null;
    return u.href.length <= CONSOLE_URL_MAX_LENGTH ? u.href : null;
  } catch {
    return null;
  }
}

/** Longest console link handed out (the default one is about 80 characters). */
export const CONSOLE_URL_MAX_LENGTH = 200;

function templateProblem(env: NodeJS.ProcessEnv, name: 'CONSOLE_INCIDENT_URL' | 'CONSOLE_HOST_URL', what: string): string | null {
  const raw = (env[name] ?? '').trim();
  if (!raw) return null;
  // The value itself is never echoed (it could carry credentials): only what is wrong with it
  if (!raw.includes('{id}')) return `${name} has no {id} placeholder: ${what} links are left out`;
  const probe = buildFromTemplate('0'.repeat(24), raw, consoleOrigin((env.BITDEFENDER_BASE_URL ?? '').trim()) ?? 'https://console.invalid');
  if (!probe) return `${name} does not give an absolute http(s) URL without credentials of at most ${CONSOLE_URL_MAX_LENGTH} characters: ${what} links are left out`;
  return null;
}

/** Why CONSOLE_INCIDENT_URL cannot produce links (for one startup warning), or null when it is usable / unset. */
export function consoleIncidentTemplateProblem(env: NodeJS.ProcessEnv = process.env): string | null {
  return templateProblem(env, 'CONSOLE_INCIDENT_URL', 'incident');
}

/** Why CONSOLE_HOST_URL cannot produce links (for one startup warning), or null when it is usable / unset. */
export function consoleHostTemplateProblem(env: NodeJS.ProcessEnv = process.env): string | null {
  return templateProblem(env, 'CONSOLE_HOST_URL', 'host');
}

/** consoleIncidentUrl(id) from the process environment (read per call: cheap, and tests can change it). */
export function consoleIncidentUrl(id: unknown, env: NodeJS.ProcessEnv = process.env): string | null {
  return buildConsoleIncidentUrl(id, consoleLinkConfig(env));
}

/** consoleHostUrl(protectedEntityId) from the process environment. */
export function consoleHostUrl(protectedEntityId: unknown, env: NodeJS.ProcessEnv = process.env): string | null {
  return buildConsoleHostUrl(protectedEntityId, consoleLinkConfig(env));
}
