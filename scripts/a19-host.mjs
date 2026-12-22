import { createHash, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { appendFile, readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { encodeCommand, scopeDigest } from './autonomy-auth.mjs';
import { createPilotInstallationAuth } from './dev-004/github-pilot-app.mjs';
import { createGitHubPilotTransport } from './dev-004/github-pilot-transport.mjs';
import { createR2Collector } from './a19-r2-evidence.mjs';
import { createR2GitHub } from './a19-r2-github.mjs';
import { checkpoint, journal, poSandbox as p, verifyStructuralContext } from './a19-structural-preview.mjs';
import { createActivityReader, createTipVerifier, delegationRelease, delegationStep, reconcileStopped } from './a19-delegation.mjs';

const [owner,repo] = p.repo.split('/');
const repositoryId = p.id;
const positive = n => Number.isSafeInteger(n) && n > 0;
const sha = s => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s);
const digest = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
function requireHost(ok) {
  if (!ok) throw Error('A19 host evidence unavailable');
}

export function request(env,mode) {
  const emergency = ['checkpoint','revoke','reconcile'].includes(mode);
  const pr = Number(env.A19_PR);
  const role = ['attest','cleanup','revoke'].includes(mode) ? 'attester' : 'executor';
  requireHost(positive(pr) && String(pr) === env.A19_PR &&
    positive(Number(env.GITHUB_RUN_ID)) && String(Number(env.GITHUB_RUN_ID)) === env.GITHUB_RUN_ID &&
    env.RUNNER_ENVIRONMENT === 'github-hosted' && env.RUNNER_OS === 'Linux' &&
    env.GITHUB_JOB === mode && (mode === 'prepare' || sha(env.A19_HEAD)));
  if (emergency) {
    requireHost(env.GITHUB_ACTIONS === 'true' && env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
      env.GITHUB_ACTOR === owner && env.GITHUB_TRIGGERING_ACTOR === owner &&
      env.GITHUB_ACTOR_ID === String(p.ownerId) && env.GITHUB_RUN_ATTEMPT === '1' &&
      env.GITHUB_REPOSITORY === p.repo && env.GITHUB_REPOSITORY_ID === String(repositoryId) &&
      env.GITHUB_REPOSITORY_OWNER_ID === String(p.ownerId) && env.GITHUB_REF === p.ref &&
      env.GITHUB_REF_PROTECTED === 'true' && sha(env.GITHUB_SHA) && env.GITHUB_SHA === env.GITHUB_WORKFLOW_SHA &&
      env.GITHUB_WORKFLOW_REF === p.repo + '/.github/workflows/a19-stop.yml@' + p.ref);
  } else {
    requireHost(['prepare','attest','execute','cleanup'].includes(mode));
    verifyStructuralContext(env,role === 'attester' ? 'attest' : 'execute',{repositoryId,baseRef:'main'});
  }
  return {pr,role};
}

export function validateApps({attester,executor}) {
  for (const key of ['appId','installationId','botId']) {
    requireHost(positive(attester[key]) && positive(executor[key]) && attester[key] !== executor[key]);
  }
  for (const app of [attester,executor]) {
    requireHost(typeof app.slug === 'string' && /^[a-z0-9-]{1,100}$/.test(app.slug) && attester.slug !== executor.slug);
  }
}

// Verify the installation itself as well as the narrowed token checked by pilot auth.
export function appFetch(fetch,role,app) {
  const permissions = {actions:'read',metadata:'read',pull_requests:'read',
    checks:role === 'attester' ? 'write' : 'read',contents:role === 'executor' ? 'write' : 'read'};
  return async (url,options) => {
    const response = await fetch(url,options);
    if (options.method === 'GET' && response.status === 200 &&
        (url === 'https://api.github.com/app' || url === 'https://api.github.com/app/installations/' + app.installationId)) {
      const data = await response.clone().json();
      requireHost(isDeepStrictEqual(data.permissions,permissions) &&
        (url.endsWith('/app') ? data.slug === app.slug : data.app_slug === app.slug));
    }
    return response;
  };
}

export function admission(policy,env,control,time) {
  const m = control.mandate;
  const q = policy.quota;
  const retention = Number(env.GITHUB_RETENTION_DAYS);
  requireHost(positive(retention) && retention === q.retentionDays && retention <= 90 &&
    positive(q.checkedAt) && positive(q.until) && time >= q.checkedAt && time < q.until &&
    control.until <= q.until && q.until - q.checkedAt <= retention * 86400000 &&
    q.overageCents === 0 && q.artifactBytes === 0 && q.runner === 'ubuntu-latest' &&
    positive(q.totalMinutes) && positive(q.fixtureMinutes) && positive(q.extraMinutes) &&
    q.extraMinutes >= 8 && positive(m.includedMinutes) &&
    m.includedMinutes <= q.totalMinutes - q.fixtureMinutes - q.extraMinutes &&
    m.minutesPerRun === 16 && m.emergencyMinutes === 4 && m.minIntervalMs >= 60000 &&
    m.attesterAppId === policy.attester.appId && m.scope.executorId === policy.executor.botId &&
    isDeepStrictEqual(m.scope.paths,['docs/sandbox/a19-proof.md']) &&
    digest(policy.adminEvidenceDigest));
  return m.includedMinutes;
}

export async function releaseFor(policy,baseSha,read = readFile) {
  validateApps(policy);
  const ownerKey = createPublicKey(policy.ownerPublicKey);
  const release = await delegationRelease({baseSha,ownerKey,read,sourceSha:policy.sourceSha,
    approvedRulesDigest:policy.approvedRulesDigest,permissionsDigest:scopeDigest(policy)});
  return {ownerKey,release};
}

export async function terminalProof(recovery,policy,row,get) {
  const key = createPublicKey(policy.witnessPublicKey);
  const ownerKey = createPublicKey(policy.ownerPublicKey);
  const {proof,signature} = recovery;
  requireHost(key.asymmetricKeyType === 'ed25519' && !key.equals(ownerKey) &&
    verify(null,encodeCommand({kind:'a19-terminal-proof-v1',proof}),key,Buffer.from(signature,'base64url')));
  const run = await get('/actions/runs/' + row.runId);
  const pr = await get('/pulls/' + row.target.pr);
  requireHost(run.id === row.runId && run.repository.id === repositoryId && run.status === 'completed' &&
    run.head_sha === row.target.baseSha && run.run_attempt === 1 && run.path === '.github/workflows/' + p.workflow &&
    pr.number === row.target.pr && pr.base.repo.id === repositoryId && pr.merged === false);
  return proof;
}

export function trustPins(policy) {
  const fingerprint = pem => {
    const key = createPublicKey(pem);
    requireHost(key.asymmetricKeyType === 'ed25519');
    return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
  };
  return {attester:policy.attester,executor:policy.executor,owner:fingerprint(policy.ownerPublicKey),
    witness:policy.witnessPublicKey ? fingerprint(policy.witnessPublicKey) : null};
}

export async function host(env,mode,fetch = globalThis.fetch,read = readFile,phase = () => {}) {
  phase('request');
  const {role,pr} = request(env,mode);
  phase('pins');
  const policy = JSON.parse(env.A19_POLICY);
  validateApps(policy);
  const pins = JSON.parse(await read(new URL('../state/a19-trust.json',import.meta.url),'utf8'));
  requireHost(isDeepStrictEqual(pins,trustPins(policy)));
  const app = policy[role];
  phase('auth');
  const auth = createPilotInstallationAuth({...app,ownerId:p.ownerId,repositoryId,
    privateKey:createPrivateKey(env.A19_PRIVATE_KEY),role:'a19-' + role,fetch:appFetch(fetch,role,app)});
  delete env.A19_PRIVATE_KEY;
  const {getToken} = auth;
  const executorId = policy.executor.botId;
  const common = {owner,repo,repositoryId,getToken};
  const client = transport => createR2GitHub({...common,role,executorActorId:executorId,fetch:transport});
  const github = client(fetch);
  const {reader,checks} = github;
  const {get} = reader;
  try {
    const token = await getToken();
    const bot = await fetch('https://api.github.com/users/' + app.slug + '%5Bbot%5D',{
      method:'GET',headers:{Authorization:'Bearer ' + token},redirect:'error',signal:AbortSignal.timeout(10000)});
    requireHost(bot.status === 200);
    const identity = await bot.json();
    requireHost(identity.id === app.botId && identity.type === 'Bot' && identity.login === app.slug + '[bot]');
    if (mode === 'cleanup' || mode === 'revoke') {
      phase('revoke');
      const target = {repositoryId,pr,headSha:env.A19_HEAD,attesterAppId:app.appId};
      await checks.fail(target);
      requireHost((await checks.read(target))?.conclusion === 'failure');
      return {status:'revoked'};
    }
    phase('release');
    const {release,ownerKey} = await releaseFor(policy,env.GITHUB_SHA,read);
    const scope = JSON.parse(await read(new URL('../state/a19-scope.json',import.meta.url),'utf8'));
    requireHost(scopeDigest(scope) === policy.reviewedScope);
    const transport = createGitHubPilotTransport({...common,fetch,
      stateRef:'refs/heads/' + p.claimBranch,statePath:'state/a19.json'});
    const {seed,controlRoot,reviewedScope} = policy;
    const verify = createTipVerifier({get,readActivity:createActivityReader({fetch,getToken}),
      ownerKey,reviewedScope,release,seed,controlRoot,executorId,remainingMinutes:() => policy.quota.totalMinutes});
    phase('verify');
    const options = {role,repositoryId,transport:role === 'executor' ? transport :
      {readRef:transport.readRef,readFileAtCommit:transport.readFileAtCommit},
      verifyTip:async (...args) => {
        phase('verify');
        const snapshot = await verify(...args);
        if (snapshot.control.enabled) {
          phase('admission');
          try { snapshot.freeMinutes = admission(policy,env,snapshot.control,Date.now()); }
          catch { snapshot.control.enabled = false; }
        }
        if (snapshot.control.stopped) phase('stop');
        return snapshot;
      }};
    if (mode === 'checkpoint' || mode === 'reconcile') {
      await checkpoint(options);
      const transact = journal(options);
      await transact(({control}) => requireHost(control.stopped === true && !control.enabled));
      if (mode === 'checkpoint') return {status:'stopped'};
      const recovery = JSON.parse(env.A19_RECOVERY);
      requireHost(recovery.envelope.record.target.pr === pr && recovery.envelope.record.target.headSha === env.A19_HEAD);
      await reconcileStopped({transact,ownerKey,envelope:recovery.envelope,
        readEvidence:row => terminalProof(recovery,policy,row,get)});
      return {status:'reconciled'};
    }
    const collect = createR2Collector({owner,repo,profile:p,role,...reader});
    return await delegationStep({mode,env,pr,options,get,checks,phase,
      collect:async (target,scope) => {
        requireHost(target.headSha === env.A19_HEAD);
        return collect(target,scope);
      },makeExecutor:wrap => client(wrap(fetch))});
  } finally {
    try { await auth.revoke(); }
    catch { phase('retire-token'); throw Error('A19 revocation uncertain'); }
  }
}

const reasons = new Set(['unknown-evidence','scope','control','target','head','base','threads',
  'reserved-or-unscoped','authorship','review','ci','intent','race','duplicate','unavailable',
  'execution-disabled','attestation','occupied-or-consumed','changed-before-send']);
export function outcome(result) {
  const status = ['reserved','attested','merged','revoked','stopped','reconciled','unknown','denied']
    .includes(result.status) ? result.status : 'unknown';
  return reasons.has(result.reason) ? status + ' ' + result.reason : status;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let stage = 'runtime';
  try {
    requireHost(process.versions.node.split('.')[0] === '22');
    const result = await host(process.env,process.argv[2],fetch,readFile,value => { stage = value; });
    stage = 'output';
    if (result.status === 'reserved') await appendFile(process.env.GITHUB_OUTPUT,'head=' + result.target.headSha + '\n');
    console.log(outcome(result));
    if (!['reserved','attested','merged','revoked','stopped','reconciled'].includes(result.status)) process.exitCode = 1;
  } catch {
    console.error('A19 blocked or outcome uncertain at ' + stage);
    process.exitCode = 1;
  }
}
