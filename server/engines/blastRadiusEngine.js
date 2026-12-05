// Blast Radius Map Engine
// Builds a dependency graph: Package -> Repositories -> Teams
// so clicking any package reveals every affected service and owning team.

const { REPOS } = require('../data/demoData');

function buildBlastRadiusGraph() {
  const packageMap = new Map();

  for (const repo of REPOS) {
    for (const dep of repo.dependencies) {
      if (!packageMap.has(dep.name)) {
        packageMap.set(dep.name, {
          package: dep.name,
          versions: new Set(),
          repos: [],
          teams: new Set()
        });
      }
      const entry = packageMap.get(dep.name);
      entry.versions.add(dep.version);
      entry.repos.push({
        id: repo.id,
        name: repo.name,
        team: repo.team,
        criticality: repo.criticality,
        version: dep.version,
        direct: dep.direct
      });
      entry.teams.add(repo.team);
    }
  }

  const packages = Array.from(packageMap.values()).map(p => ({
    package: p.package,
    versions: Array.from(p.versions),
    repoCount: p.repos.length,
    teamCount: p.teams.size,
    teams: Array.from(p.teams),
    repos: p.repos,
    blastScore: p.repos.reduce((acc, r) => acc + (r.criticality === 'CRITICAL' ? 35 : r.criticality === 'HIGH' ? 20 : 10), 0)
  }));

  packages.sort((a, b) => b.blastScore - a.blastScore);
  return packages;
}

function getPackageBlastRadius(packageName) {
  const all = buildBlastRadiusGraph();
  return all.find(p => p.package === packageName) || null;
}

module.exports = {
  buildBlastRadiusGraph,
  getPackageBlastRadius
};
