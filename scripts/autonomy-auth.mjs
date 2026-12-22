import { createHash, verify } from 'node:crypto';

// The verifier authenticates an Ed25519 key holder, not a provider identity.
// Keys and scope MUST originate from a protected trusted configuration; a
// durable atomic nonce/claim store is required before any external action.
const scalar = v => typeof v === 'string' || typeof v === 'boolean' || (Number.isSafeInteger(v) && typeof v === 'number') || v === null;
function canonical(value) {
  if (scalar(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) throw new Error('invalid command');
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
export function encodeCommand(command) {
  return Buffer.from('gta-answerbase:autonomy-control:v1\n' + canonical(command), 'utf8');
}
export const scopeDigest = scope => createHash('sha256').update(encodeCommand(scope)).digest('hex');
export function verifyCommand({ scope, keys, now = Date.now }, envelope) {
  const c = envelope?.command;
  const key = c && Object.hasOwn(keys ?? {}, c.actor) ? keys[c.actor] : null;
  const t = now();
  if (!c || !scope || c.scopeId !== scope.id || c.revision !== scope.revision ||
      typeof c.actor !== 'string' || !/^[a-z0-9-]{1,80}$/.test(c.nonce ?? '') ||
      !Number.isSafeInteger(c.issuedAt) || !Number.isSafeInteger(c.expiresAt) ||
      !Number.isSafeInteger(t) || c.issuedAt > t + 5000 || c.expiresAt <= t || c.expiresAt <= c.issuedAt || c.expiresAt - c.issuedAt > 120_000 ||
      key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519' ||
      typeof envelope.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(envelope.signature)) throw new Error('unauthorized');
  const control = c.actor === 'owner';
  if (!c.event || !(control ? ['pause', 'resume', 'resolve-publication', 'resolve-budget'].includes(c.event.type) : scope.actors?.includes(c.actor) && ['reserve', 'settle', 'unknown', 'claim', 'complete', 'status', 'sweep'].includes(c.event.type))) throw new Error('unauthorized');
  let bytes;
  try { bytes = encodeCommand(c); } catch { throw new Error('unauthorized'); }
  const signature = Buffer.from(envelope.signature, 'base64url');
  if (signature.toString('base64url') !== envelope.signature || !verify(null, bytes, key, signature)) throw new Error('unauthorized');
  return { event: structuredClone(c.event), nonce: c.nonce, context: { verified: true, actor: c.actor, control, scope: structuredClone(scope), now: t } };
}
