# Acrionix Shield

[![npm version](https://img.shields.io/npm/v/acrionix-shield.svg)](https://www.npmjs.com/package/acrionix-shield)
[![npm downloads](https://img.shields.io/npm/dw/acrionix-shield.svg)](https://www.npmjs.com/package/acrionix-shield)
[![license](https://img.shields.io/npm/l/acrionix-shield.svg)](https://github.com/andrei-gogo/acrionix-shield/blob/main/LICENSE)

> If you find this useful, please give it a star on GitHub — it helps others discover the project and keeps us motivated to improve it!

**Pre-publish security scanner — catches source leaks, leaked secrets and known-bad dependencies across seven dependency ecosystems, plus Node.js/Java/PHP runtime, Docker, git history and GitHub Actions checks.**

Built by [Acrionix Technologies](https://acrionix.com) in response to the [Anthropic/Claude Code source leak](https://www.cnbc.com/2026/03/31/anthropic-leak-claude-code-internal-source.html) and the [axios supply chain attack](https://socket.dev/blog/axios-supply-chain-attack) of March 2026.

---

## The Problem

On March 31, 2026, two major security incidents shook the npm ecosystem:

1. **Anthropic's Claude Code** accidentally published a `.map` file containing references to 500,000 lines of unobfuscated source code on a public cloud bucket
2. **axios** (400M+ weekly downloads) was compromised — versions `1.14.1` and `0.30.4` injected a malicious `plain-crypto-js` dependency that harvested credentials

**Acrionix Shield** is a zero-dependency CLI that catches both types of issues before they reach production.

## Quick Start

```bash
npx acrionix-shield check
```

That's it. No config needed.

### See a real scan

This repository includes an [intentionally vulnerable PHP Dockerfile](https://github.com/andrei-gogo/acrionix-shield/blob/main/examples/php-runtime/Dockerfile). From a directory outside the Shield checkout, run:

```bash
git clone https://github.com/andrei-gogo/acrionix-shield.git
npx acrionix-shield@1.3.2 scan-php --dir acrionix-shield/examples/php-runtime
```

Shield reports the affected runtime and the precise patch to use:

```text
[1/1] Scanning PHP runtime and Composer dependencies...
CRITICAL (1 finding)
  PHP2Shell — PHP 8.3.30 is unpatched
  File: Dockerfile:1
  Advisory: CVE-2026-109618, CVE-2026-109619
  Fix: Upgrade to PHP 8.3.36 or later
Found 1 issue(s). Review before publishing.
```

The example contains no real application or secrets. See the [reproduction and fix](https://github.com/andrei-gogo/acrionix-shield/blob/main/examples/php-runtime/README.md). Shield uses a finite offline advisory list; a clean scan does not replace your ecosystem's full audit tools. [Coverage limits](#coverage-limits) explain what it can and cannot check.

## What It Scans

### Source Leak Scanner
- `.map` source map files that expose your source code
- `.env`, `.pem`, `.key` files with secrets
- Cloud storage URLs (AWS S3, Google Cloud, Azure Blob, **Cloudflare R2**)
- Hardcoded secrets and provider keys: AWS, GitHub, npm, OpenAI, Anthropic, Slack, Stripe, SendGrid, Square, Google, and database URLs with credentials (22 provider formats, shared with the git scanner)
- Embedded private keys and certificates
- Internal file paths (`/Users/...`, `C:\Users\...`)
- `sourceMappingURL` references in compiled code
- Missing `.npmignore` or `files` field warnings

### JavaScript and TypeScript Source Review

`scan-js` checks `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` source files for dynamic `eval()` / `new Function()`, variable interpolation into `child_process.exec()` shell commands, and disabled TLS certificate verification. It skips common generated and dependency directories. Findings point to lines for human review; the scanner does not prove that input is attacker controlled or that a complete application is secure. npm package advisories remain in `scan-deps`.

### Supply Chain Scanner
- **Known compromised packages** (axios, event-stream, ua-parser-js, keyv/cacheable worm seed releases, node-ipc, tensorlake, @subql/common, the MALFEX packages, and more)
- **Curated npm vulnerabilities:** React Server Components RCE in affected `react-server-dom-*` 19.x releases and Next.js AVIF optimization RCE in affected `next` releases; findings explain the deployment conditions
- Advisory sources: [React's RSC advisory](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3), [Next.js AVIF advisory](https://github.com/advisories/GHSA-2xp9-vwfh-vxw4), [agent-framework malware record](https://github.com/advisories/GHSA-764m-3ppc-5m73), and [keyv malware record](https://github.com/advisories/GHSA-3p9h-f68w-m6fx)
- **Typosquatting detection** (catches `axois` instead of `axios`, `1odash` instead of `lodash`)
- **Suspicious registries** (packages resolved from non-standard URLs)
- **Missing integrity hashes** in lockfiles
- Supports `package-lock.json`, classic Yarn v1 `yarn.lock`, and `pnpm-lock.yaml` (Yarn Berry lockfiles are not parsed yet)
- Every installed copy is checked, so a safe nested copy cannot hide a vulnerable top-level one
- Registry URLs in findings are shown as scheme, host and path only — credentials, query string and fragment are removed
- **Node.js runtime (Node2Shell, CVE-2026-111497):** official `node` images in Dockerfile/compose, `.nvmrc`, `.node-version` and `.tool-versions` are checked against the fixed releases 22.23.4, 24.22.1 and 26.12.1. Lines before 22 and odd lines (23, 25) are end-of-life. Floating tags such as `node:22` or `node:lts` are reported as unverified, because the patch level depends on when the image was pulled. `engines.node` ranges are not evaluated.

### Dependency Ecosystems

Offline, curated rules for seven dependency ecosystems:

| Ecosystem | Files read | Checks |
|---|---|---|
| npm | `package-lock.json`, `yarn.lock` (v1), `pnpm-lock.yaml` | Compromised packages, React Server Components and Next.js AVIF RCE ranges, typosquats, registries, integrity |
| Python / PyPI | `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pip.conf` / `pip.ini` | Compromised packages (incl. litellm and agent-framework 1.26.1/1.26.2), known-vulnerable ranges (Brotli/brotlicffi CVE-2026-111497, Pillow < 13.0.0), typosquats, insecure pip config |
| Java | Dockerfile / compose Java images, `.java-version`, `.tool-versions`, `.sdkmanrc`, `pom.xml`, `build.gradle`, `build.gradle.kts` | Java4Shell runtime check plus curated Log4j, Spring web, Struts, Jackson and fastjson advisories |
| .NET / NuGet | `.csproj`, `.fsproj`, `.vbproj`, `packages.config` | Curated NuGet advisory ranges (log4net, Newtonsoft.Json, OData and others) |
| Ruby | `Gemfile`, `Gemfile.lock` | Curated hijacked gem releases (including rest-client 1.6.10–1.6.13), typosquats, HTTP sources |
| Go | `go.mod` (`go.sum` only without `go.mod`) | Curated module advisory ranges, local `replace` |
| PHP | Dockerfile / compose `php` images, `.php-version`, `.tool-versions`, `composer.json`, `composer.lock` | PHP runtime advisories (PHP2Shell), Composer TLS settings, optional custom Composer blocklist |

### Java Runtime (Java4Shell)

[CVE-2026-114938](https://access.redhat.com/security/vulnerabilities/RHSB-2026-018) affects the Java Base64 decoder on **x86-64 CPUs with AVX-512 VBMI**, when an application decodes attacker-controlled Base64. OpenJDK 17.0.6 and later can be affected; OpenJDK 8/11 and ARM64 are outside this issue. The Oracle [November 2026 update](https://www.oracle.com/security-alerts/cspunov2026.html) and [17.0.21.1 release notes](https://www.oracle.com/java/technologies/javase/17-0-21-1-relnotes.html) document the vendor fix. Other vendors may use different build numbers or backports.

`scan-java` checks recognized Java base images in Dockerfiles and compose files, including final stages that inherit a named stage. It also checks `.java-version`, `.tool-versions` and `.sdkmanrc` as development hints. A **high** container finding means a declared release predates the published fix level; it is **potentially affected**, subject to the deployed vendor build, CPU and application behavior. **Medium** covers development hints, copied runtimes, floating tags, likely Java images from other vendors, and unknown patch levels. Check `java -version` and the vendor advisory on the deployed host. `-XX:-UseBASE64Intrinsics` is a mitigation if a patched build is not yet available; a final Docker stage that declares it in `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` or the Java launch command gets a low finding pending runtime confirmation.

### PHP Runtime (PHP2Shell)

[PHP2Shell](https://www.php.net/archive/2026.php#2026-10-21-5) (CVE-2026-109618, CVE-2026-109619) is a remote code execution bug in the PHP interpreter itself, fixed in 8.2.35, 8.3.36, 8.4.27 and 8.5.12. `scan-php` reads the PHP version a project declares:

- **Critical:** official `php` image or development pin below the fixed release, or PHP 8.1 and older (end-of-life)
- **High (unverified):** floating tags like `php:8.4-apache` or `php:latest`, prerelease or unrecognised tags
- **Medium (unverified):** a deployable app (`"type": "project"` or a Dockerfile) with no `php` base image. `.php-version`, `.tool-versions` and `config.platform.php` are development hints and never prove the deployed runtime is patched.

### Ruby Runtime

[GHSA-3p8q-wmhx-vm2w](https://github.com/ruby/ruby/security/advisories/GHSA-3p8q-wmhx-vm2w) is a critical heap buffer overflow in Ruby's regular expression compiler. Applications that compile attacker-controlled patterns may allow remote code execution. Ruby 3.3.14, 3.4.13 and 4.0.10 contain the fix. `scan-ruby` checks official `ruby` images in Dockerfiles and compose files, plus `.ruby-version` and `.tool-versions` as development hints. Exact affected image versions are critical; floating tags and development hints need runtime verification. Confirm the deployed interpreter with `ruby -v`.

### Mongoose

[CVE-2026-125120](https://github.com/advisories/GHSA-pcrw-h46h-c93h) affects Mongoose's `countDocuments()` calls when an application relies on `sanitizeFilter` for untrusted filter input. `scan-deps` checks installed versions in npm, Yarn and pnpm lockfiles. Upgrade to 6.13.11, 7.8.12, 8.24.3 or 9.9.2 on the corresponding major line.

### Docker
- Unpinned or `latest` base images, containers running as root
- Privileged mode, host network or PID namespace in compose files
- Secrets in `ENV`/`ARG`, sensitive files copied into images, insecure `curl`/`wget`/`pip` flags

### Git
- Secrets added in the last 50 commits (new files and edits to existing files): 28 rules, the 22 provider formats plus looser ones (Mailgun, Twilio, JWT, Heroku) that would misfire on minified files
- Sensitive files missing from `.gitignore`

### GitHub Actions
Reads `.github/workflows/*.yml` and a root `action.yml`:
- **Critical:** an action whose tags still point at malware: `actions-cool/issues-helper` and `actions-cool/maintain-one-comment` (every tag moved to an imposter commit that steals runner credentials, May 2026; never cleaned up). A SHA pin of these is medium: check the commit is a legitimate release.
- **Medium (past incident):** `aquasecurity/trivy-action` below 0.35.0 and `aquasecurity/setup-trivy` below 0.2.6 served a credential stealer on March 19-20 2026 ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). The tags have since been restored, so Shield reports the exposure window: if the workflow ran then, rotate its secrets. A repo scan cannot tell whether it did.
- **High:** untrusted input such as `${{ github.event.pull_request.title }}` interpolated into a `run:` or `github-script` block (script injection), and `pull_request_target` workflows that check out the pull request's code.
- **High / medium / low:** `toJSON(secrets)` exposing all repository secrets (high), base64 decoded into a shell (medium), or a downloaded script piped into a shell (low). These are generic warning signs seen in [StepSecurity's WFX Phantom investigation](https://www.stepsecurity.io/blog/wfx-phantom-the-github-actions-secret-stealer); a match alone does not establish that the workflow is malicious.
- **Medium / low:** actions pinned to a tag or branch instead of a full commit SHA (low for GitHub's own `actions/*` and `github/*`).

Secret values that the scanners detect are redacted in CLI and JSON output (for example `pass…[redacted 36 chars]`). Redaction applies to detected matches; a secret no rule recognises is not found and therefore not reported at all.

## Coverage Limits

Acrionix Shield is an offline scanner with curated rules. A clean result means none of its rules matched, not that a project is free of vulnerabilities.

The [daily npm advisory review workflow](.github/workflows/daily-npm-advisories.yml) checks GitHub's reviewed high and critical npm advisories plus malware advisories. It opens one dated GitHub issue with a prioritized shortlist of advisory IDs the scanner does not already reference; the workflow run summary contains the full list. The workflow does not add unreviewed rules or publish npm releases automatically; a maintainer checks affected versions and exploit conditions before adding a rule and releasing an updated Shield package.

- **No full advisory database.** Ecosystem checks use a finite, curated list of high-impact incidents with affected versions or ranges taken from vendor advisories, GHSA/OSV and the original researchers. The scanner works offline and does not query any feed, so new or less-known vulnerabilities are not covered until a release adds them. Run it alongside each ecosystem's own audit:

  | Ecosystem | Full advisory check |
  |---|---|
  | npm | `npm audit` |
  | Python | `pip-audit` |
  | PHP | `composer audit` |
  | Ruby | `bundle-audit` |
  | Go | `govulncheck ./...` |
  | .NET | `dotnet list package --vulnerable` |
  | Java | OWASP Dependency-Check or `mvn org.owasp:dependency-check-maven:check` |
  | Any | [osv-scanner](https://google.github.io/osv-scanner/) |

- **Version ranges** are checked against plain numeric versions; Python requirements need exact pins (`==`) or lockfile versions. A loose requirement like `pillow>=10` is reported as "not verified" (low), never as safe or vulnerable. Pre-release and post-release versions are not compared.
- **React/Next.js advisories:** lockfile versions can identify affected packages, but Shield cannot establish whether a React app serves Server Components or whether a Next.js deployment optimizes attacker-controlled AVIF images. The RSC rule checks installed `react-server-dom-*` packages; a framework that bundles its own copy, including Next.js, may not expose one in the lockfile. React and Next.js prereleases are reported as unverified.
- **Java / .NET / Ruby / Go parsers:** Java reads direct Maven/Gradle declarations but does not parse Gradle map-style coordinates (`group:`, `name:`, `version:`), resolve property substitutions, transitive dependencies or the final build graph. .NET scans project references but may miss centrally managed package versions. Both check each parsed declaration, even if another file names a patched version of the same package. Ruby prefers `Gemfile.lock` when present. Go reads `go.mod` requirements, which may differ from the build's final selected versions after minimal-version selection and `replace`; Go pseudo-versions outside the few exact seeds are not range-compared. Use the ecosystem audit commands above for resolved dependency checks.
- **Java runtime:** only recognized Java images and version manager files are inspected. Dockerfiles are found in the root and the fixed paths listed by the Docker scanner, not recursively across a monorepo. Images assembled from a system package manager, custom `docker build --target` stages, host-installed JDKs, CPU features, vendor backports and actual Base64 input paths cannot be verified from the repository. A Maven compiler target or Gradle toolchain is not treated as a deployed runtime.
- **Node.js runtime:** only versions declared in the repo are checked; `engines.node` ranges and runtimes installed another way need `node -v` in the real environment.
- **JavaScript source:** `scan-js` is a small rule set, not a full data-flow analyzer. It does not establish whether an `innerHTML` assignment is unsafe or whether every injection path is covered. Review browser rendering and input handling separately.
- **Composer:** there is no built-in Composer package blocklist. You can add entries under `knownCompromised.php`. Without `composer.lock`, constraints like `^1.0` are evaluated as ranges; constraints the scanner can't evaluate are reported as "not evaluated".
- **PHP runtime:** only versions declared in the repo are checked. A server or image that installs PHP another way still needs `php -v` in the real environment. Vendor backports (Debian, Ubuntu, RHEL) are not recognised.
- **Yarn and pnpm:** common Yarn Classic/Berry and pnpm v6/v9 package entries are read, but unusual aliases, peer resolution variants and workspace layouts may be missed. Use `npm audit` or another ecosystem audit against the resolved install as well.
- **Ruby runtime:** only official `ruby` images and version manager files are inspected. Custom images, package-manager installations and images assembled by copying a Ruby binary require `ruby -v` in the deployed environment.
- **GitHub Actions** workflows are read line by line, without a YAML parser: flow-style step lists and YAML anchors are not followed, and `pull_request_target` detection covers the whole file.
- **Short-lived CI compromises:** a current checkout cannot reveal a malicious workflow that was pushed, executed, reverted and deleted. Review commit history and Actions run gaps when investigating an incident.
- **npm Trusted Publishing** (["SlugFest"](https://bloom.security/blog/slugfest-millions-of-ai-agents-download-exposed-npm-packages)): the affected package list is not public, so there is nothing to block. Maintainers should check that their trusted-publisher repo and workflow are still theirs after renames or transfers. Provenance alone does not prove a release is safe: the malicious tensorlake 0.5.144 had valid provenance.

## Usage

```bash
# Run all checks
npx acrionix-shield check

# Scan for source leaks only
npx acrionix-shield scan-leaks

# Scan npm dependencies only
npx acrionix-shield scan-deps

# Scan one ecosystem or area
npx acrionix-shield scan-python
npx acrionix-shield scan-java
npx acrionix-shield scan-dotnet
npx acrionix-shield scan-ruby
npx acrionix-shield scan-go
npx acrionix-shield scan-php
npx acrionix-shield scan-docker
npx acrionix-shield scan-git
npx acrionix-shield scan-actions

# CI mode — exit code 1 on any finding
npx acrionix-shield check --ci

# Only report high and critical issues
npx acrionix-shield check --severity high

# JSON output for programmatic use
npx acrionix-shield check --json

# Scan a specific directory
npx acrionix-shield check --dir ./dist
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Check
on: [push, pull_request]
jobs:
  shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - run: npx acrionix-shield check --ci --severity high
```

Shield's own Actions check reports these `@v4` tags as low (unpinned first-party actions). Pin them to a full commit SHA if your policy requires it.

`--severity high` gates the build on high and critical findings only. Medium and low findings (for example a secret in a test fixture, or an unidentified PHP runtime) are hidden by that flag but still deserve review.

### Pre-publish Hook

Add to your `package.json`:

```json
{
  "scripts": {
    "prepublishOnly": "npx acrionix-shield check --ci"
  }
}
```

## Configuration

Create a `.shieldrc.json` in your project root for custom rules:

```json
{
  "ignorePatterns": ["test/fixtures/.*", "docs/.*"],
  "customCloudPatterns": [
    {
      "pattern": "https://my-internal-cdn\\.example\\.com",
      "description": "Internal CDN URL",
      "severity": "high"
    }
  ],
  "customSensitivePatterns": [
    {
      "pattern": "INTERNAL_SECRET_[A-Z0-9]+",
      "description": "Internal secret token",
      "severity": "critical"
    }
  ],
  "knownCompromised": {
    "my-internal-pkg": [
      {
        "versions": ["2.0.0"],
        "advisory": "Internal advisory #42",
        "description": "Compromised build artifact",
        "severity": "critical"
      }
    ],
    "actions": ["my-org/old-deploy-action"],
    "php": {
      "acme/widget": [
        {
          "versions": ["1.4.2"],
          "advisory": "Internal advisory #43",
          "description": "Compromised Composer release",
          "severity": "critical"
        }
      ]
    }
  }
}
```

Top-level entries in `knownCompromised` are npm packages. Composer packages go under `knownCompromised.php`, and GitHub Actions (`owner/repo`, any tag) under `knownCompromised.actions`.

## Programmatic API

```js
const { runPhpScan, runLeakScan } = require('acrionix-shield');

const findings = await runPhpScan('/path/to/project');
```

Exports: `runLeakScan`, `runSupplyChainScan`, `runPythonScan`, `runJavaScan`, `runDotnetScan`, `runRubyScan`, `runGoScan`, `runPhpScan`, `runDockerScan`, `runGitScan`, `runActionsScan`, `formatResults`.

## Severity Levels

| Level | Icon | Meaning |
|-------|------|---------|
| **Critical** | 🚨 | Immediate action required — active exploit, leaked secrets, compromised package |
| **High** | 🔴 | Serious risk — source code exposure, cloud storage URLs, suspicious registries |
| **Medium** | 🟡 | Should fix — missing lockfile, missing integrity hashes, config issues |
| **Low** | 🔵 | Informational — metadata files, backup files |

## Zero Dependencies

Acrionix Shield has **zero npm dependencies**. It uses only Node.js built-in modules. This is intentional — a security tool should not itself be vulnerable to supply chain attacks.

## License

MIT — [Acrionix Technologies](https://acrionix.com)
