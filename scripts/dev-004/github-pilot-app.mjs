import { sign } from 'node:crypto';

const API = 'https://api.github.com';
const PERMISSIONS = Object.freeze({
  metadata: 'read',
  contents: 'write',
  issues: 'read',
  pull_requests: 'read',
  checks: 'read',
  actions: 'read',
});
const A19_EVIDENCE_PERMISSIONS = {
  metadata: 'read', pull_requests: 'read', actions: 'read',
};
const positive = value => Number.isSafeInteger(value) && value > 0;
const jsonPart = data => Buffer.from(JSON.stringify(data)).toString('base64url');

export function createPilotInstallationAuth({
  appId, installationId, ownerId, repositoryId, privateKey, fetch, now = Date.now, role = 'dispatcher',
}) {
  const permissions = {
    dispatcher: PERMISSIONS,
    'a19-attester': { ...A19_EVIDENCE_PERMISSIONS, contents: 'read', checks: 'write' },
    'a19-executor': { ...A19_EVIDENCE_PERMISSIONS, contents: 'write', checks: 'read' },
  }[role];
  if (!['dispatcher', 'a19-attester', 'a19-executor'].includes(role) ||
      ![appId, installationId, ownerId, repositoryId].every(positive) || typeof fetch !== 'function' ||
      privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'rsa' ||
      privateKey.asymmetricKeyDetails?.modulusLength < 2048) {
    throw new Error('Invalid Dispatcher App configuration');
  }

  let current;
  let refreshing;
  let revoking;
  let issuanceUncertain = false;

  function jwt() {
    const seconds = Math.floor(now() / 1000);
    const unsigned = jsonPart({ alg: 'RS256', typ: 'JWT' }) + '.' +
      jsonPart({ iss: String(appId), iat: seconds - 60, exp: seconds + 4 * 60 });
    return unsigned + '.' + sign('sha256', Buffer.from(unsigned), privateKey).toString('base64url');
  }

  async function api(method, path, credential, body, expectedStatus) {
    try {
      const response = await fetch(API + path, {
        method,
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: 'Bearer ' + credential,
          'X-GitHub-Api-Version': '2022-11-28',
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
      if (response.status !== expectedStatus) throw new Error();
      return expectedStatus === 204 ? null : await response.json();
    } catch {
      throw new Error('Dispatcher App request failed');
    }
  }

  async function retire(grant) {
    if (!grant) return { status: 'no-active-token' };
    if (grant.expires <= now()) return { status: 'expired' };
    await api('DELETE', '/installation/token', grant.token, null, 204);
    return { status: 'revoked' };
  }

  async function refresh() {
    await retire(current);
    current = undefined;
    const credential = jwt();
    const app = await api('GET', '/app', credential, null, 200);
    if (app?.id !== appId || app.owner?.id !== ownerId) throw new Error('Dispatcher App identity mismatch');
    const path = '/app/installations/' + installationId;
    const installation = await api('GET', path, credential, null, 200);
    if (installation?.id !== installationId || installation.app_id !== appId ||
        installation.account?.id !== ownerId || installation.repository_selection !== 'selected' ||
        installation.suspended_at !== null) throw new Error('Dispatcher installation is unavailable');
    // A timeout can occur after GitHub minted the credential. Never retry
    // issuance in this process until an operator has reconciled the grant.
    issuanceUncertain = true;
    const grant = await api('POST', path + '/access_tokens', credential, {
      repository_ids: [repositoryId], permissions,
    }, 201);
    const token = grant?.token;
    if (typeof token !== 'string' || !/^ghs_[a-zA-Z0-9._-]+$/.test(token)) {
      throw new Error('Dispatcher token reply is invalid');
    }
    try {
      const expires = Date.parse(grant.expires_at);
      if (!Number.isFinite(expires) || expires <= now() + 60_000 || expires > now() + 3_660_000 ||
          grant.repository_selection !== 'selected' ||
          Object.keys(grant.permissions ?? {}).length !== Object.keys(permissions).length ||
          Object.entries(permissions).some(([name, level]) => grant.permissions?.[name] !== level)) {
        throw new Error('Dispatcher grant exceeded its scope');
      }
      const repositories = await api('GET', '/installation/repositories?per_page=2', token, null, 200);
      if (repositories?.total_count !== 1 || repositories.repositories?.length !== 1 ||
          repositories.repositories[0]?.id !== repositoryId || repositories.repositories[0]?.owner?.id !== ownerId) {
        throw new Error('Dispatcher token repository mismatch');
      }
      issuanceUncertain = false;
      return { token, expires };
    } catch (error) {
      await api('DELETE', '/installation/token', token, null, 204);
      issuanceUncertain = false;
      throw error;
    }
  }

  async function getToken() {
    if (revoking) throw new Error('Dispatcher token use is paused');
    if (current?.expires > now() + 60_000) return current.token;
    if (!refreshing && issuanceUncertain) throw new Error('Dispatcher token issuance is uncertain');
    refreshing ??= refresh().then(grant => {
      current = grant;
      return grant;
    }).finally(() => { refreshing = undefined; });
    const grant = await refreshing;
    if (revoking) throw new Error('Dispatcher token use is paused');
    return grant.token;
  }

  function revoke() {
    // Terminal for this instance, even if the server cannot confirm
    // revocation. Explicit operator reconciliation is then required.
    revoking ??= (async () => {
      const grant = refreshing ? await refreshing : current;
      if (issuanceUncertain) throw new Error('Dispatcher token issuance is uncertain');
      const result = await retire(grant);
      current = undefined;
      return result;
    })();
    return revoking;
  }

  return { getToken, revoke };
}
