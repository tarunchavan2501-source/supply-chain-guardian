// Signed Decision Attestations Engine (Sigstore / SLSA-style)
// Uses Node.js built-in Ed25519 cryptography to sign every ALLOW/BLOCK decision
// and verify attestation integrity for auditors.

const crypto = require('node:crypto');

// Generate an ephemeral Ed25519 signing keypair for the Guardian authority
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const PUBLIC_KEY_PEM = publicKey.export({ type: 'spki', format: 'pem' });
const KEY_ID = 'guardian-sigstore-ed25519-' + crypto.createHash('sha256').update(PUBLIC_KEY_PEM).digest('hex').slice(0, 12);

const attestationLog = [];
let rekorCounter = 10482910;

function signDecisionAttestation({ repo, prNumber, actor, decision, summary, policyIds = [], findingsCount = 0 }) {
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [
      {
        name: `${repo}#PR-${prNumber}`,
        digest: {
          sha256: crypto.createHash('sha256').update(`${repo}:${prNumber}:${summary}`).digest('hex')
        }
      }
    ],
    predicateType: 'https://guardian.dev/attestations/SupplyChainDecision/v1',
    predicate: {
      decision, // 'ALLOW' | 'BLOCK' | 'WARN'
      repo,
      prNumber,
      actor,
      summary,
      policiesEvaluated: policyIds,
      findingsCount,
      builder: { id: 'https://guardian.dev/ci-gate/v1' },
      timestamp: new Date().toISOString()
    }
  };

  const payloadBase64 = Buffer.from(JSON.stringify(statement)).toString('base64');
  const signature = crypto.sign(null, Buffer.from(payloadBase64, 'utf8'), privateKey).toString('base64');

  rekorCounter += 1;
  const attestation = {
    id: `att-${crypto.randomUUID().slice(0, 8)}`,
    rekorLogIndex: rekorCounter,
    keyId: KEY_ID,
    algorithm: 'Ed25519',
    payloadType: 'application/vnd.in-toto+json',
    payloadBase64,
    signature,
    statement,
    verified: true
  };

  attestationLog.unshift(attestation);
  return attestation;
}

function verifyAttestation(attestation) {
  try {
    const isValid = crypto.verify(
      null,
      Buffer.from(attestation.payloadBase64, 'utf8'),
      publicKey,
      Buffer.from(attestation.signature, 'base64')
    );
    return {
      id: attestation.id,
      valid: isValid,
      keyId: attestation.keyId,
      rekorLogIndex: attestation.rekorLogIndex,
      verifiedAt: new Date().toISOString()
    };
  } catch (err) {
    return { id: attestation.id, valid: false, error: err.message };
  }
}

function seedInitialAttestations() {
  if (attestationLog.length > 0) return;
  signDecisionAttestation({
    repo: 'payments-service',
    prNumber: 412,
    actor: 'alex.chen',
    decision: 'ALLOW',
    summary: 'stripe@14.12.0 passed trust score (97/100) and license policy.',
    policyIds: ['pol-gpl-payments', 'pol-install-scripts'],
    findingsCount: 0
  });
  signDecisionAttestation({
    repo: 'admin-portal',
    prNumber: 431,
    actor: 'dependabot[bot]',
    decision: 'BLOCK',
    summary: 'Blocked event-stream-helper@2.1.1: new postinstall script & base64 exfiltration.',
    policyIds: ['pol-install-scripts'],
    findingsCount: 3
  });
  signDecisionAttestation({
    repo: 'auth-gateway',
    prNumber: 442,
    actor: 'sam.rivera',
    decision: 'BLOCK',
    summary: 'Blocked lodahs@4.17.21: suspected typosquatting of "lodash" (edit distance 2).',
    policyIds: ['pol-install-scripts'],
    findingsCount: 2
  });
}

seedInitialAttestations();

module.exports = {
  signDecisionAttestation,
  verifyAttestation,
  getAttestations: () => attestationLog,
  getPublicKeyPem: () => PUBLIC_KEY_PEM,
  KEY_ID
};
