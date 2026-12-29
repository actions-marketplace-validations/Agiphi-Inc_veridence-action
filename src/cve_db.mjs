/**
 * Curated offline vulnerability advisory index for air-gapped dependency checks.
 * Teams running inside zero-egress M&A clean rooms can also supply an updated
 * local OSV/JSON bundle via `--cve-db /path/to/advisories.json`.
 */

export const BUNDLED_CVE_ADVISORIES = [
  // Node / JavaScript ecosystem
  { ecosystem: "npm", pkg: "next", below: "15.2.3", cve: "CVE-2025-29927", severity: "high", summary: "Next.js middleware authorization bypass via crafted x-middleware-subrequest header." },
  { ecosystem: "npm", pkg: "jsonwebtoken", below: "9.0.0", cve: "CVE-2022-23529", severity: "high", summary: "Improper secretOrPublicKey validation in jsonwebtoken allowing arbitrary code execution." },
  { ecosystem: "npm", pkg: "axios", below: "1.7.4", cve: "CVE-2024-39338", severity: "high", summary: "Axios SSRF and credential leakage on unexpected path-relative URLs." },
  { ecosystem: "npm", pkg: "lodash", below: "4.17.21", cve: "CVE-2021-23337", severity: "high", summary: "Command injection and prototype pollution in lodash template/zipObjectDeep." },
  { ecosystem: "npm", pkg: "express", below: "4.19.2", cve: "CVE-2024-29041", severity: "medium", summary: "Open redirect vulnerability in Express response.redirect handling." },
  { ecosystem: "npm", pkg: "qs", below: "6.10.3", cve: "CVE-2022-24999", severity: "high", summary: "Prototype pollution in qs query parser." },
  // Python ecosystem
  { ecosystem: "pypi", pkg: "cryptography", below: "43.0.1", cve: "CVE-2024-26130", severity: "high", summary: "NULL pointer dereference and memory safety bugs in legacy cryptography releases." },
  { ecosystem: "pypi", pkg: "django", below: "4.2.16", cve: "CVE-2024-45231", severity: "high", summary: "Multiple DoS and credential enumeration advisories in older Django 4.2.x branches." },
  { ecosystem: "pypi", pkg: "urllib3", below: "2.2.2", cve: "CVE-2024-37891", severity: "medium", summary: "Proxy-Authorization header not stripped on cross-origin redirects." },
  { ecosystem: "pypi", pkg: "requests", below: "2.32.0", cve: "CVE-2024-35195", severity: "medium", summary: "TLS verification bypass when reusing a Session with verify=False." },
  { ecosystem: "pypi", pkg: "jinja2", below: "3.1.4", cve: "CVE-2024-34064", severity: "medium", summary: "HTML attribute injection via xmlattr filter in Jinja2." },
  { ecosystem: "pypi", pkg: "pyjwt", below: "2.4.0", cve: "CVE-2022-29217", severity: "high", summary: "Key confusion / algorithm verification flaw in older PyJWT." },
  { ecosystem: "pypi", pkg: "werkzeug", below: "3.0.3", cve: "CVE-2024-34069", severity: "high", summary: "Remote code execution when debugger is reachable in Werkzeug." },
  { ecosystem: "pypi", pkg: "starlette", below: "0.40.0", cve: "CVE-2024-47874", severity: "high", summary: "Multipart form parsing denial of service in Starlette / FastAPI." },
  // Go ecosystem
  { ecosystem: "go", pkg: "golang.org/x/crypto", below: "0.31.0", cve: "CVE-2024-45337", severity: "high", summary: "SSH server authorization bypass in golang.org/x/crypto/ssh." },
  { ecosystem: "go", pkg: "golang.org/x/net", below: "0.33.0", cve: "CVE-2024-45338", severity: "high", summary: "Non-linear HTML parsing denial of service in golang.org/x/net/html." },
];

export function parseSemverTuple(raw) {
  if (!raw) return null;
  const clean = String(raw).trim().replace(/^[v=^~<>]+/, "").split(/[-+]/)[0];
  const parts = clean.split(".").map((p) => Number.parseInt(p, 10));
  if (parts.length === 0 || parts.some((n) => Number.isNaN(n))) return null;
  while (parts.length < 3) parts.push(0);
  return parts.slice(0, 3);
}

export function isVersionBelow(found, threshold) {
  const a = parseSemverTuple(found);
  const b = parseSemverTuple(threshold);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

export function extractDependenciesFromManifest(fileNameLower, text) {
  const deps = [];
  if (fileNameLower === "requirements.txt") {
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i].split("#")[0].trim();
      const m = /^([A-Za-z0-9_.-]+)\s*==\s*([0-9][A-Za-z0-9._-]*)/.exec(ln);
      if (m) {
        deps.push({ ecosystem: "pypi", pkg: m[1].toLowerCase(), version: m[2], line: i + 1 });
      }
    }
  } else if (fileNameLower === "package-lock.json") {
    try {
      const parsed = JSON.parse(text);
      const packages = parsed.packages || {};
      for (const [k, v] of Object.entries(packages)) {
        if (!k || !v || !v.version) continue;
        const idx = k.lastIndexOf("node_modules/");
        const name = idx >= 0 ? k.slice(idx + "node_modules/".length).toLowerCase() : k.toLowerCase();
        deps.push({ ecosystem: "npm", pkg: name, version: String(v.version), line: 1 });
      }
    } catch {
      return deps;
    }
  } else if (fileNameLower === "package.json") {
    try {
      const parsed = JSON.parse(text);
      const all = { ...(parsed.dependencies || {}), ...(parsed.devDependencies || {}) };
      for (const [pkg, ver] of Object.entries(all)) {
        const clean = String(ver || "").trim();
        if (/^[~^=]?\d+\.\d+/.test(clean)) {
          deps.push({ ecosystem: "npm", pkg: pkg.toLowerCase(), version: clean, line: 1 });
        }
      }
    } catch {
      return deps;
    }
  } else if (fileNameLower === "go.mod") {
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const m = /^\s*(?:require\s+)?([a-z0-9._/-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)/i.exec(lines[i]);
      if (m) {
        deps.push({ ecosystem: "go", pkg: m[1].toLowerCase(), version: m[2], line: i + 1 });
      }
    }
  }
  return deps;
}
