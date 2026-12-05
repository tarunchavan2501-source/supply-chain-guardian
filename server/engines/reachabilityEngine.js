// Reachability-Aware Triage Engine
// Checks whether vulnerable functions/symbols of a CVE are actually imported
// and invoked in the repository's source files, cutting alert noise.

const { VULN_DB } = require('../data/demoData');

function compareSemver(v1, v2) {
  const p1 = v1.replace(/^[^0-9]*/, '').split('.').map(Number);
  const p2 = v2.replace(/^[^0-9]*/, '').split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const a = p1[i] || 0;
    const b = p2[i] || 0;
    if (a < b) return -1;
    if (a > b) return 1;
  }
  return 0;
}

function isVersionAffected(version, range) {
  if (range.startsWith('<')) {
    return compareSemver(version, range.slice(1)) < 0;
  }
  return false;
}

function analyzeReachabilityForFile(filePath, content, packageName, vulnerableSymbols) {
  const lines = content.split('\n');
  const importedAliases = [];

  // Match ES imports: import _ from 'lodash'; import { template } from 'lodash';
  const esDefaultImport = new RegExp(`import\\s+([A-Za-z_$][\\w$]*)\\s+from\\s+['"]${packageName}['"]`);
  const esNamedImport = new RegExp(`import\\s*\\{([^}]+)\\}\\s*from\\s+['"]${packageName}['"]`);
  const cjsRequire = new RegExp(`(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\(['"]${packageName}['"]\\)`);

  let importsPackage = false;
  let namedBindings = [];

  for (const line of lines) {
    const mDef = line.match(esDefaultImport) || line.match(cjsRequire);
    if (mDef) {
      importsPackage = true;
      importedAliases.push(mDef[1]);
    }
    const mNamed = line.match(esNamedImport);
    if (mNamed) {
      importsPackage = true;
      namedBindings = mNamed[1].split(',').map(s => s.trim().split(/\s+as\s+/)[0].trim());
    }
  }

  if (!importsPackage) {
    return { imported: false, callSites: [] };
  }

  const callSites = [];
  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;

    for (const sym of vulnerableSymbols) {
      // Check alias.symbol( or direct symbol( when package is imported
      for (const alias of importedAliases) {
        const memberCall = new RegExp(`\\b${alias}\\.${sym}\\s*\\(`);
        const directCall = sym === packageName ? new RegExp(`\\b${alias}\\s*\\(`) : null;
        if (memberCall.test(line) || (directCall && directCall.test(line))) {
          callSites.push({
            file: filePath,
            line: idx + 1,
            symbol: `${alias}.${sym}()`,
            snippet: trimmed
          });
        }
      }
      if (namedBindings.includes(sym)) {
        const namedCall = new RegExp(`\\b${sym}\\s*\\(`);
        if (namedCall.test(line)) {
          callSites.push({
            file: filePath,
            line: idx + 1,
            symbol: `${sym}()`,
            snippet: trimmed
          });
        }
      }
    }
  });

  return { imported: true, callSites };
}

function analyzeRepoReachability(repo) {
  const findings = [];

  for (const dep of repo.dependencies) {
    const matchingVulns = VULN_DB.filter(
      v => v.package === dep.name && isVersionAffected(dep.version, v.affectedRange)
    );

    for (const vuln of matchingVulns) {
      const allCallSites = [];
      let packageImportedAnywhere = false;
      const scannedFiles = [];

      for (const [filePath, content] of Object.entries(repo.sourceFiles || {})) {
        const res = analyzeReachabilityForFile(filePath, content, dep.name, vuln.vulnerableSymbols);
        if (res.imported) packageImportedAnywhere = true;
        if (res.callSites.length > 0) {
          allCallSites.push(...res.callSites);
        }
        scannedFiles.push(filePath);
      }

      const reachable = allCallSites.length > 0;

      findings.push({
        cveId: vuln.id,
        package: dep.name,
        installedVersion: dep.version,
        fixedVersion: vuln.fixedVersion,
        severity: vuln.severity,
        cvss: vuln.cvss,
        title: vuln.title,
        vulnerableSymbols: vuln.vulnerableSymbols,
        reachable,
        status: reachable ? 'REACHABLE' : 'NOT_REACHABLE',
        priority: reachable ? vuln.severity : 'SUPPRESSED_LOW',
        packageImported: packageImportedAnywhere,
        callSites: allCallSites,
        rationale: reachable
          ? `Vulnerable symbol(s) [${vuln.vulnerableSymbols.join(', ')}] invoked at ${allCallSites.map(c => `${c.file}:${c.line}`).join(', ')}.`
          : packageImportedAnywhere
            ? `Package "${dep.name}" is imported, but vulnerable symbol(s) [${vuln.vulnerableSymbols.join(', ')}] are never called across ${scannedFiles.length} source file(s).`
            : `Package "${dep.name}" is transitive or unused in scanned source files; vulnerable path is unreachable.`,
        remediation: vuln.remediation
      });
    }
  }

  return findings;
}

function analyzeCustomCodeReachability({ packageName, vulnerableSymbol, sourceCode }) {
  const res = analyzeReachabilityForFile('custom-input.ts', sourceCode, packageName, [vulnerableSymbol]);
  const reachable = res.callSites.length > 0;
  return {
    packageName,
    vulnerableSymbol,
    reachable,
    status: reachable ? 'REACHABLE' : 'NOT_REACHABLE',
    imported: res.imported,
    callSites: res.callSites,
    rationale: reachable
      ? `Confirmed call path to ${vulnerableSymbol}() at line(s) ${res.callSites.map(c => c.line).join(', ')}.`
      : res.imported
        ? `Package "${packageName}" is imported, but "${vulnerableSymbol}()" is never invoked. Safe to deprioritize.`
        : `Package "${packageName}" is not imported in the analyzed module.`
  };
}

module.exports = {
  analyzeRepoReachability,
  analyzeCustomCodeReachability,
  isVersionAffected
};
