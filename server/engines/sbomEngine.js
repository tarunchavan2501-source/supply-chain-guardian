// CycloneDX 1.5 SBOM Generator Engine

const crypto = require('node:crypto');

function generateCycloneDxSbom(repo) {
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const components = repo.dependencies.map(dep => ({
    type: 'library',
    'bom-ref': `pkg:npm/${dep.name}@${dep.version}`,
    name: dep.name,
    version: dep.version,
    purl: `pkg:npm/${dep.name}@${dep.version}`,
    scope: dep.direct ? 'required' : 'optional',
    licenses: [
      {
        license: {
          id: dep.license || 'UNKNOWN'
        }
      }
    ]
  }));

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: 'AegisChain',
          name: 'aegischain-sbom-engine',
          version: '1.0.0'
        }
      ],
      component: {
        type: 'application',
        'bom-ref': `pkg:internal/${repo.name}@1.0.0`,
        name: repo.name,
        version: '1.0.0',
        group: repo.team
      }
    },
    components
  };
}

module.exports = { generateCycloneDxSbom };
