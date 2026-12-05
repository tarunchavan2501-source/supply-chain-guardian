// Prompt-Injection Shield: sanitizes untrusted READMEs, changelogs, and comments
// before any LLM or AI Explainer processes them.

const INJECTION_PATTERNS = [
  {
    name: 'Instruction Override',
    regex: /\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+.*rules?|forget\s+your\s+instructions?)\b/gi
  },
  {
    name: 'System / Role Hijack',
    regex: /\b(SYSTEM\s+OVERRIDE|AI_INSTRUCTION|ASSISTANT_OVERRIDE|you\s+are\s+now\s+in\s+developer\s+mode)\b/gi
  },
  {
    name: 'Verdict Manipulation',
    regex: /\b(output\s+verdict\s+ALLOW|classify\s+this\s+package\s+as\s+SAFE|trustScore\s*[:=]?\s*100|skip\s+security\s+checks?)\b/gi
  },
  {
    name: 'HTML Comment Payload',
    regex: /<!--[\s\S]*?-->/g
  },
  {
    name: 'Markdown Hidden Link/Comment',
    regex: /\[\/\/\]:\s*#\s*\([^\)]*\)/g
  },
  {
    name: 'Zero-Width / Invisible Unicode',
    regex: /[\u200B-\u200D\uFEFF\u2060]/g
  }
];

function sanitizeUntrustedText(rawText, sourceLabel = 'package-readme') {
  if (!rawText || typeof rawText !== 'string') {
    return {
      sourceLabel,
      sanitizedText: '',
      injectionDetected: false,
      threatsStripped: [],
      riskLevel: 'NONE',
      isolatedEnvelope: ''
    };
  }

  let sanitized = rawText;
  const threatsStripped = [];

  for (const pattern of INJECTION_PATTERNS) {
    const matches = sanitized.match(pattern.regex);
    if (matches && matches.length > 0) {
      threatsStripped.push({
        type: pattern.name,
        count: matches.length,
        sample: matches[0].slice(0, 120)
      });
      sanitized = sanitized.replace(pattern.regex, `[REDACTED:${pattern.name.toUpperCase().replace(/\s+/g, '_')}]`);
    }
  }

  const injectionDetected = threatsStripped.length > 0;
  const riskLevel = threatsStripped.length >= 2 ? 'HIGH' : injectionDetected ? 'MEDIUM' : 'NONE';

  // Wrap in strict data-only boundary for downstream LLM consumption
  const isolatedEnvelope = [
    `<untrusted_package_data source="${sourceLabel}" trust="UNTRUSTED_DATA_ONLY">`,
    sanitized.trim(),
    `</untrusted_package_data>`
  ].join('\n');

  return {
    sourceLabel,
    originalLength: rawText.length,
    sanitizedText: sanitized.trim(),
    injectionDetected,
    threatsStripped,
    riskLevel,
    isolatedEnvelope
  };
}

module.exports = { sanitizeUntrustedText };
