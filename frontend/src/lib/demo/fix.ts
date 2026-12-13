// "Fix vulnerability" plans: an automatic manifest patch for dependency bumps, step-by-step guidance otherwise.
import type { FixPlan, FixStrategy } from '../types'
import type { Component, Finding } from './model'

interface Advice { strategy: FixStrategy; summary: string; steps: string[] }

const RULES: Record<string, Advice> = {
  'sfera.sql.grant-all-to-public': { strategy: 'CONFIG_CHANGE', summary: 'Replace GRANT ALL TO PUBLIC with least-privilege grants to a dedicated role.', steps: [
    'Create a role per consumer (e.g. app_read, app_write).',
    'GRANT only the needed privileges (SELECT/INSERT/UPDATE) on the needed tables to that role.',
    'REVOKE ALL ... FROM PUBLIC in a new migration so existing databases are fixed too.'] },
  'sfera.sql.password-in-ddl': { strategy: 'SECRET_ROTATION', summary: 'Remove the literal password from the DDL and rotate it.', steps: [
    'Create the role without a password in the migration, or read it from a secret at deploy time.',
    'Rotate the exposed password immediately: it is in version-control history.',
    'Store credentials in a secret manager (Vault, AWS/GCP Secret Manager, Kubernetes secret).'] },
  'sfera.sql.superuser-role': { strategy: 'CONFIG_CHANGE', summary: 'Drop SUPERUSER from application roles.', steps: [
    'ALTER ROLE <role> NOSUPERUSER NOCREATEROLE NOCREATEDB;', 'Grant the application only the schema/table privileges it uses.'] },
  'sfera.sql.row-level-security-disabled': { strategy: 'CONFIG_CHANGE', summary: 'Enable row-level security on the table and add explicit policies.', steps: [
    'ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;', "CREATE POLICY ... USING (tenant_id = current_setting('app.tenant_id')::uuid);",
    'Test that each role only sees its own rows.'] },
  'sfera.data.ssl-disabled-connection': { strategy: 'CONFIG_CHANGE', summary: 'Require TLS on the database connection.', steps: [
    'Set sslmode=require (or verify-full with the CA certificate) in the connection string.',
    'Enforce TLS on the server side (e.g. rds.force_ssl=1 / hostssl in pg_hba.conf).'] },
  'sfera.data.credentials-in-connection-string': { strategy: 'SECRET_ROTATION', summary: 'Move credentials out of the connection string and rotate them.', steps: [
    'Read user/password from environment variables or a secret manager.', 'Rotate the exposed credentials.'] },
  'sfera.data.dbt-hardcoded-password': { strategy: 'SECRET_ROTATION', summary: 'Use env_var() in profiles.yml instead of a literal password.', steps: [
    `password: "{{ env_var('DBT_PASSWORD') }}"`, 'Rotate the exposed password and remove it from git history.'] },
  'sfera.python.sql-string-format': { strategy: 'CODE_CHANGE', summary: 'Use parameterized queries instead of building SQL with string formatting.', steps: [
    'cursor.execute("SELECT ... WHERE id = %s", (user_id,)) instead of f-strings / % / .format().',
    'For identifiers (table/column names) validate against an allow-list.'] },
}

const KEYWORDS: [string[], Advice][] = [
  [['sql', 'sqli'], { strategy: 'CODE_CHANGE', summary: 'Prevent SQL injection with parameterized queries.', steps: [
    'Use prepared statements / bind parameters (JDBC PreparedStatement, JPA :param, ORM query builders).',
    'Never concatenate user input into SQL; allow-list dynamic identifiers.', "Add a regression test with a malicious input such as ' OR 1=1 --."] }],
  [['xss', 'cross-site', 'innerhtml', 'dangerouslysetinnerhtml'], { strategy: 'CODE_CHANGE', summary: 'Encode output and avoid raw HTML sinks to prevent XSS.', steps: [
    'Render user data as text (React {value}, textContent) instead of innerHTML / dangerouslySetInnerHTML.',
    'If HTML is required, sanitize it with a vetted library (DOMPurify, OWASP Java HTML Sanitizer).',
    'Add a Content-Security-Policy header as defense in depth.'] }],
  [['command', 'exec', 'subprocess', 'shell', 'eval'], { strategy: 'CODE_CHANGE', summary: 'Prevent command / code injection.', steps: [
    'Pass arguments as an array (ProcessBuilder(List), subprocess.run([...], shell=False)); never eval() user input.',
    'Never build shell strings from user input; validate against an allow-list.'] }],
  [['deserializ', 'pickle', 'yaml.load', 'xxe', 'xml'], { strategy: 'CODE_CHANGE', summary: 'Avoid unsafe parsing and deserialization of untrusted data.', steps: [
    'Use data-only formats (JSON) with explicit schemas.',
    'Use safe loaders (yaml.safe_load), disable DOCTYPE/external entities in XML parsers, and use type allow-lists for Java/Jackson polymorphism.'] }],
  [['md5', 'sha1', 'weak', 'ecb'], { strategy: 'CODE_CHANGE', summary: 'Replace weak cryptography.', steps: [
    'Use SHA-256+ for integrity, AES-GCM for encryption, and bcrypt/scrypt/Argon2 for passwords.',
    'Re-hash or re-encrypt existing data during a migration window.'] }],
  [['jwt'], { strategy: 'SECRET_ROTATION', summary: 'Load the JWT signing key from a secret store and rotate it.', steps: [
    'Replace the hard-coded secret with an environment variable or secret-manager lookup.',
    'Rotate the key: every token signed with the leaked one must be considered forgeable.'] }],
  [['debug'], { strategy: 'CONFIG_CHANGE', summary: 'Disable debug mode in deployed environments.', steps: [
    'Drive debug from configuration (FLASK_DEBUG=0 in production).', 'Fail the build if debug is enabled in the production profile.'] }],
]

function advise(f: Finding): Advice {
  const exact = RULES[f.ruleId]
  if (exact) return exact
  const nz = (s: string | null) => s ?? 'the affected file'
  switch (f.category ?? 'SAST') {
    case 'SECRET': return { strategy: 'SECRET_ROTATION', summary: 'Revoke and rotate the leaked secret, then remove it from the code.', steps: [
      'Revoke / rotate the credential at its issuer first: assume it is compromised.',
      `Replace the literal with an environment variable or secret-manager lookup${f.filePath ? ` in ${f.filePath}` : ''}.`,
      'Purge it from git history (git filter-repo / BFG) and force-push, or treat history as public.',
      "Check the provider's access logs for use of the leaked secret.", 'Add a pre-commit secret scanner (gitleaks) to stop recurrences.'] }
    case 'CONTAINER': return f.packageName
      ? { strategy: 'BASE_IMAGE_UPGRADE', summary: `Rebuild the image on a patched base so ${f.packageName} is upgraded.`, steps: [
          'Bump the FROM image to the latest patch tag (or a slimmer/distroless variant).',
          `Or upgrade the OS package explicitly: apt-get install --only-upgrade ${f.packageName}${f.fixedVersion ? ` (fixed in ${f.fixedVersion})` : ''}.`,
          'Rebuild without cache, push, and re-scan.'] }
      : { strategy: 'BASE_IMAGE_UPGRADE', summary: 'Fix the Dockerfile misconfiguration.', steps: [
          'Apply the change described by the rule (e.g. add a non-root USER, pin image tags, add HEALTHCHECK).', 'Rebuild and re-scan.'] }
    case 'IAC': return { strategy: 'CONFIG_CHANGE', summary: 'Harden the infrastructure configuration.', steps: [
      `Apply the secure setting described by rule ${f.ruleId} in ${nz(f.filePath)}.`,
      'Run terraform plan / kubectl diff to confirm only the intended change.', 'Re-scan to verify.'] }
    case 'SCA': return { strategy: 'DEPENDENCY_UPGRADE', summary: f.fixedVersion ? `Upgrade ${nz(f.packageName)} to ${f.fixedVersion}.` : `No fixed version is published yet for ${nz(f.packageName)}.`,
      steps: f.fixedVersion
        ? ['The dependency is not declared directly in the manifest (it is transitive).',
           `Pin it: Maven <dependencyManagement>, npm "overrides", pip constraints file, Go \`go get ${nz(f.packageName)}@${f.fixedVersion}\`.`,
           'Or upgrade the direct dependency that pulls it in.', 'Rebuild, run the tests and re-scan.']
        : ['Check whether the vulnerable code path is reachable in this component.',
           'Apply a vendor workaround or replace the library; otherwise accept the risk with an expiry date.'] }
    case 'SAST': {
      const hay = `${f.ruleId} ${f.title}`.toLowerCase()
      const hit = KEYWORDS.find(([keys]) => keys.some((k) => hay.includes(k)))
      return hit ? hit[1] : { strategy: 'CODE_CHANGE', summary: `Fix the flagged code at ${nz(f.filePath)}${f.lineNumber ? `:${f.lineNumber}` : ''}.`, steps: [
        'Review the rule description and reference for the secure pattern.', 'Apply the fix, add a test covering the insecure input, and re-scan.'] }
    }
  }
}

/** Lockfiles map to the manifest the version is declared in. */
const MANIFEST: Record<string, string> = {
  'pom.xml': 'pom.xml', 'package.json': 'package.json', 'package-lock.json': 'package.json', 'yarn.lock': 'package.json',
  'requirements.txt': 'requirements.txt', 'go.mod': 'go.mod', 'go.sum': 'go.mod', 'build.gradle': 'build.gradle',
}

function patchFor(manifest: string, pkg: string, from: string, to: string): string {
  const head = `--- a/${manifest}\n+++ b/${manifest}\n`
  switch (manifest) {
    case 'pom.xml': {
      const [group, artifact] = pkg.includes(':') ? pkg.split(':') : [pkg, pkg]
      return `${head}@@ -41,7 +41,7 @@\n         <dependency>\n             <groupId>${group}</groupId>\n             <artifactId>${artifact}</artifactId>\n-            <version>${from}</version>\n+            <version>${to}</version>\n         </dependency>\n`
    }
    case 'package.json':
      return `${head}@@ -18,7 +18,7 @@\n   "dependencies": {\n-    "${pkg}": "^${from}",\n+    "${pkg}": "^${to}",\n`
    case 'requirements.txt':
      return `${head}@@ -3,3 +3,3 @@\n-${pkg}==${from}\n+${pkg}==${to}\n`
    case 'go.mod':
      return `${head}@@ -5,7 +5,7 @@\n require (\n-\t${pkg} v${from}\n+\t${pkg} v${to}\n )\n`
    default:
      return `${head}@@ -1,1 +1,1 @@\n-${pkg}:${from}\n+${pkg}:${to}\n`
  }
}

export function buildFixPlan(f: Finding, comp: Component): FixPlan {
  const onGithub = comp.sourceType === 'GITHUB' && !!comp.repositoryUrl
  const manifest = f.filePath ? MANIFEST[f.filePath.split('/').pop() ?? ''] : undefined
  if (f.category === 'SCA' && f.fixedVersion && f.packageName && f.installedVersion && manifest) {
    return {
      findingId: f.id, strategy: 'DEPENDENCY_UPGRADE', automated: true,
      summary: `Upgrade ${f.packageName} from ${f.installedVersion} to ${f.fixedVersion} in ${manifest}.`,
      steps: [`Bump ${f.packageName} to ${f.fixedVersion} in ${manifest} (patch below).`,
        manifest === 'package.json' ? 'Run npm install to refresh package-lock.json.' : 'Refresh the lockfile / dependency cache.',
        'Build, run the tests and re-scan: the finding resolves when the scanner no longer detects it.'],
      filePath: manifest, fromVersion: f.installedVersion, toVersion: f.fixedVersion,
      patch: patchFor(manifest, f.packageName, f.installedVersion, f.fixedVersion),
      pullRequestAvailable: onGithub,
      pullRequestHint: onGithub ? null : 'Pull requests are available for components linked to a GitHub repository. Download the patch instead.',
    }
  }
  const a = advise(f)
  return {
    findingId: f.id, strategy: a.strategy, automated: false, summary: a.summary, steps: a.steps,
    filePath: f.filePath, fromVersion: f.installedVersion, toVersion: f.fixedVersion, patch: null,
    pullRequestAvailable: false, pullRequestHint: null,
  }
}
