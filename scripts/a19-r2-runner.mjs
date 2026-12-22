import { createPrivateKey, createPublicKey } from 'node:crypto';
import { createPilotInstallationAuth } from './dev-004/github-pilot-app.mjs';
import { createGitHubPilotTransport } from './dev-004/github-pilot-transport.mjs';
import { A19_STATE_PATH, createR2Claims } from './a19-r2-claims.mjs';
import { createR2ControlSource } from './a19-r2-control.mjs';
import { createR2Collector } from './a19-r2-evidence.mjs';
import { createR2GitHub } from './a19-r2-github.mjs';
import { createR2Attester, createR2Executor } from './a19-r2.mjs';
import { a19ReleaseFiles } from './a19-r2-release.mjs';
import { a19RunnerProfile, trustedR2Runner } from './a19-r2-runner-context.mjs';

async function run(env, mode) {
  const role = mode === 'execute' ? 'executor' : 'attester';
  const target = JSON.parse(env.A19_TARGET);
  const [owner, repo] = env.GITHUB_REPOSITORY.split('/');
  const appId = Number(env.A19_APP_ID);
  const executorAppId = Number(env.A19_EXECUTOR_APP_ID);
  if (!trustedR2Runner(env, mode, target) ||
      !Number.isSafeInteger(executorAppId) || executorAppId <= 0 || target.attesterAppId === executorAppId ||
      appId !== (role === 'attester' ? target.attesterAppId : executorAppId)) throw new Error('Untrusted A19 runner');
  const auth = createPilotInstallationAuth({
    appId, installationId: Number(env.A19_INSTALLATION_ID), ownerId: Number(env.GITHUB_REPOSITORY_OWNER_ID),
    repositoryId: target.repositoryId, privateKey: createPrivateKey(env.A19_PRIVATE_KEY),
    role: 'a19-' + role, fetch,
  });
  delete env.A19_PRIVATE_KEY;
  const executorActorId = Number(env.A19_EXECUTOR_ACTOR_ID);
  const github = createR2GitHub({ owner, repo, repositoryId: target.repositoryId, role, executorActorId, getToken: auth.getToken });
  try {
    if (mode === 'revoke') {
      await github.checks.fail(target);
      return { status: 'revoked' };
    }
    const profile = a19RunnerProfile(target.repositoryId);
    const releaseFiles = await a19ReleaseFiles(target.baseSha, profile);
    const readControl = createR2ControlSource({
      get: github.reader.get, ownerKey: createPublicKey(env.A19_OWNER_PUBLIC_KEY), target,
      executorActorId, releaseFiles, profile,
    });
    const collect = createR2Collector({ owner, repo, profile, role, ...github.reader });
    const common = { target, readControl, collect, checks: github.checks };
    if (role === 'attester') return await createR2Attester(common).refresh();
    const stateRef = 'refs/heads/' + profile.claimBranch;
    const transport = createGitHubPilotTransport({
      fetch, getToken: auth.getToken, owner, repo, repositoryId: target.repositoryId,
      stateRef, statePath: A19_STATE_PATH,
    });
    return await createR2Executor({
      ...common, claims: createR2Claims(transport, { seedRevision: target.stateSeedSha, stateRef }), squash: github.squash,
    })();
  } finally {
    await auth.revoke();
  }
}

try {
  const result = await run(process.env, process.argv[2]);
  process.stdout.write(JSON.stringify(result) + '\n');
  if (!['attested', 'revoked', 'merged'].includes(result.status)) process.exitCode = 1;
} catch {
  process.stderr.write('A19 worker failed or outcome could not be confirmed\n');
  process.exitCode = 1;
}
