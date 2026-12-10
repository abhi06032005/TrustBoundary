interface ReceiptStep {
  index: number;
  decision_code: string;
  allowed: boolean;
  tool_succeeded: boolean | null;
  effect_recorded: boolean;
}

export interface DecisionReceipt {
  schema: 'trustboundary.decision-receipt.v1' | 'trustboundary.decision-receipt.v2';
  receipt_id: string;
  issued_at: string;
  key_id: string;
  task_id: string;
  completed: boolean;
  steps: ReceiptStep[];
  policy_revision?: string;
}

const receiptFields = [
  'schema', 'receipt_id', 'issued_at', 'key_id', 'task_id', 'completed', 'steps',
] as const;
const fingerprintPattern = /^sha256:[a-f0-9]{64}$/;

function hasFields<K extends string>(value: unknown, fields: readonly K[]): value is Record<K, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === fields.length
    && fields.every((field) => Object.prototype.hasOwnProperty.call(value, field));
}

function isReceiptStep(value: unknown): value is ReceiptStep {
  return hasFields(value, ['index', 'decision_code', 'allowed', 'tool_succeeded', 'effect_recorded'])
    && typeof value.index === 'number' && Number.isSafeInteger(value.index) && value.index > 0
    && typeof value.decision_code === 'string'
    && typeof value.allowed === 'boolean'
    && (value.tool_succeeded === null || typeof value.tool_succeeded === 'boolean')
    && typeof value.effect_recorded === 'boolean';
}

function isDecisionReceipt(value: unknown): value is DecisionReceipt {
  const legacy = hasFields(value, receiptFields) && value.schema === 'trustboundary.decision-receipt.v1';
  const revisioned = hasFields(value, [...receiptFields, 'policy_revision'])
    && value.schema === 'trustboundary.decision-receipt.v2'
    && typeof value.policy_revision === 'string' && fingerprintPattern.test(value.policy_revision);
  return (legacy || revisioned)
    && typeof value.receipt_id === 'string'
    && typeof value.issued_at === 'string' && Number.isFinite(Date.parse(value.issued_at))
    && typeof value.key_id === 'string' && fingerprintPattern.test(value.key_id)
    && typeof value.task_id === 'string'
    && typeof value.completed === 'boolean'
    && Array.isArray(value.steps) && value.steps.every(isReceiptStep);
}

function signingBytes(receipt: DecisionReceipt) {
  const json = JSON.stringify(receipt, (_key, value: unknown) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return value;
    }
    const fields = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(fields).sort().map((key) => [key, fields[key]]));
  });
  return new TextEncoder().encode(json);
}

export async function verifyDecisionReceipt(
  json: string,
  pem: string,
  expectedPolicy?: string,
): Promise<DecisionReceipt> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Open TrustBoundary on localhost or HTTPS to verify receipts.');
  }

  let signed: unknown;
  try {
    signed = JSON.parse(json);
  } catch {
    throw new Error('The receipt file must be valid JSON.');
  }

  if (!hasFields(signed, ['receipt', 'signature']) || !isDecisionReceipt(signed.receipt)
      || typeof signed.signature !== 'string' || !/^[a-f0-9]{128}$/.test(signed.signature)) {
    throw new Error('Choose the decision_receipt object exported by the TrustBoundary v2 API.');
  }

  const match = pem.trim().match(/^-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)\s+-----END PUBLIC KEY-----$/);
  if (!match) {
    throw new Error('Choose an Ed25519 public key in PEM format.');
  }

  let key: CryptoKey;
  try {
    const der = Uint8Array.from(atob(match[1].replace(/\s/g, '')), (char) => char.charCodeAt(0));
    key = await subtle.importKey('spki', der, 'Ed25519', true, ['verify']);
  } catch (error) {
    if (error instanceof DOMException && error.name === 'NotSupportedError') {
      throw new Error('This browser cannot verify Ed25519. Use the local command-line verifier.');
    }
    throw new Error('The file could not be loaded as an Ed25519 public key.');
  }

  const raw = await subtle.exportKey('raw', key);
  const hash = new Uint8Array(await subtle.digest('SHA-256', raw));
  const fingerprint = Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (signed.receipt.key_id !== `sha256:${fingerprint}`) {
    throw new Error('The supplied public key does not match this receipt.');
  }

  const signature = new Uint8Array(64);
  for (let i = 0; i < signature.length; i++) {
    signature[i] = Number.parseInt(signed.signature.slice(i * 2, i * 2 + 2), 16);
  }
  const verified = await subtle.verify('Ed25519', key, signature, signingBytes(signed.receipt));
  if (!verified) {
    throw new Error('The receipt signature is invalid. The signed data may have changed.');
  }
  if (expectedPolicy && signed.receipt.policy_revision !== expectedPolicy) {
    throw new Error('The receipt does not attest to the expected policy revision.');
  }
  return signed.receipt;
}
