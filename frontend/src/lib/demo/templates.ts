// Finding templates the demo "scanners" produce, per technology stack (same pool the API seeded).
import type { Category, LanguageStack, Scanner, Severity } from '../types'

export interface Template {
  scanner: Scanner; category: Category; rule: string; title: string; severity: Severity
  file: string | null; pkg: string | null; installed: string | null; fixed: string | null; url: string | null
}

const sca = (scanner: Scanner, cve: string, title: string, severity: Severity, file: string, pkg: string, installed: string, fixed: string): Template =>
  ({ scanner, category: 'SCA', rule: cve, title, severity, file, pkg, installed, fixed, url: `https://nvd.nist.gov/vuln/detail/${cve}` })
const code = (scanner: Scanner, category: Category, rule: string, title: string, severity: Severity, file: string): Template =>
  ({ scanner, category, rule, title, severity, file, pkg: null, installed: null, fixed: null, url: null })
const image = (scanner: Scanner, cve: string, title: string, severity: Severity, img: string, pkg: string, installed: string, fixed: string): Template =>
  ({ scanner, category: 'CONTAINER', rule: cve, title, severity, file: img, pkg, installed, fixed, url: `https://nvd.nist.gov/vuln/detail/${cve}` })

/** CVEs in the pool that are in the CISA KEV catalog, with an indicative EPSS score. */
export const KNOWN_EXPLOITED: Record<string, number> = {
  'CVE-2021-44228': 0.944, 'CVE-2022-22965': 0.943, 'CVE-2023-4911': 0.71,
  'CVE-2022-1471': 0.62, 'CVE-2023-39325': 0.38, 'CVE-2023-25692': 0.27,
}

export const JAVA: Template[] = [
  sca('TRIVY', 'CVE-2021-44228', 'Log4Shell: remote code execution in log4j-core', 'CRITICAL', 'pom.xml', 'org.apache.logging.log4j:log4j-core', '2.14.1', '2.17.1'),
  sca('TRIVY', 'CVE-2022-22965', 'Spring4Shell: RCE via data binding', 'CRITICAL', 'pom.xml', 'org.springframework:spring-beans', '5.3.17', '5.3.18'),
  sca('GRYPE', 'CVE-2022-42003', 'Deep wrapper array nesting DoS in jackson-databind', 'HIGH', 'pom.xml', 'com.fasterxml.jackson.core:jackson-databind', '2.13.3', '2.13.4.2'),
  sca('TRIVY', 'CVE-2023-20863', 'Spring Expression DoS', 'MEDIUM', 'pom.xml', 'org.springframework:spring-expression', '5.3.26', '5.3.27'),
  sca('GRYPE', 'CVE-2022-1471', 'SnakeYAML constructor deserialization RCE', 'HIGH', 'pom.xml', 'org.yaml:snakeyaml', '1.30', '2.0'),
  code('SEMGREP', 'SAST', 'java.lang.security.audit.sqli.jdbc-sqli', 'JDBC SQL injection', 'CRITICAL', 'src/main/java/org/owasp/webgoat/lessons/sqlinjection/SqlInjectionLesson5a.java'),
  code('SEMGREP', 'SAST', 'java.lang.security.audit.crypto.weak-hash', 'Weak hash algorithm (MD5)', 'MEDIUM', 'src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java'),
  code('SEMGREP', 'SAST', 'java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing', 'XML external entity (XXE)', 'HIGH', 'src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java'),
  code('TRIVY', 'CONTAINER', 'AVD-DS-0002', 'Image runs as root user', 'HIGH', 'Dockerfile'),
  code('TRIVY', 'CONTAINER', 'AVD-DS-0001', "Base image uses ':latest' tag", 'MEDIUM', 'Dockerfile'),
  image('TRIVY', 'CVE-2023-4911', 'Looney Tunables: glibc ld.so privilege escalation', 'HIGH', 'image:eclipse-temurin:17-jre', 'libc6', '2.35-0ubuntu3.1', '2.35-0ubuntu3.4'),
  code('GITLEAKS', 'SECRET', 'aws-access-token', 'Hardcoded secret: AWS access key', 'CRITICAL', 'src/main/resources/application-dev.properties'),
  code('TRUFFLEHOG', 'SECRET', 'trufflehog-jdbc', 'Possible secret: JDBC', 'HIGH', 'docker-compose.yml'),
]

export const NODE: Template[] = [
  sca('TRIVY', 'CVE-2021-23337', 'Command injection in lodash template', 'HIGH', 'package-lock.json', 'lodash', '4.17.20', '4.17.21'),
  sca('GRYPE', 'CVE-2022-24999', 'Prototype pollution in qs', 'HIGH', 'package-lock.json', 'qs', '6.7.0', '6.7.3'),
  sca('TRIVY', 'CVE-2022-23540', 'jsonwebtoken insecure default algorithm', 'MEDIUM', 'package-lock.json', 'jsonwebtoken', '8.5.1', '9.0.0'),
  sca('GRYPE', 'CVE-2024-29041', 'Express open redirect', 'MEDIUM', 'package-lock.json', 'express', '4.18.2', '4.19.2'),
  sca('TRIVY', 'CVE-2023-26136', 'tough-cookie prototype pollution', 'MEDIUM', 'package-lock.json', 'tough-cookie', '2.5.0', '4.1.3'),
  sca('TRIVY', 'CVE-2022-25883', 'ReDoS in semver', 'LOW', 'package-lock.json', 'semver', '5.7.1', '5.7.2'),
  code('SEMGREP', 'SAST', 'javascript.sequelize.security.audit.sequelize-injection-express', 'Sequelize SQL injection', 'CRITICAL', 'routes/search.ts'),
  code('SEMGREP', 'SAST', 'javascript.express.security.audit.xss.direct-response-write', 'Reflected XSS via direct response write', 'HIGH', 'routes/trackOrder.ts'),
  code('SEMGREP', 'SAST', 'javascript.lang.security.audit.code-string-concat', 'eval() with user input', 'HIGH', 'routes/b2bOrder.ts'),
  code('SEMGREP', 'SAST', 'javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret', 'Hardcoded JWT secret', 'HIGH', 'lib/insecurity.ts'),
  code('TRIVY', 'CONTAINER', 'AVD-DS-0026', 'No HEALTHCHECK defined', 'LOW', 'Dockerfile'),
  code('GITLEAKS', 'SECRET', 'private-key', 'Hardcoded secret: RSA private key', 'CRITICAL', 'lib/insecurity.ts'),
  image('GRYPE', 'CVE-2023-5363', 'OpenSSL incorrect cipher key/IV length processing', 'HIGH', 'image:node:18-alpine', 'libcrypto3', '3.1.2-r0', '3.1.4-r0'),
]

export const PYTHON: Template[] = [
  sca('TRIVY', 'CVE-2023-30861', 'Flask session cookie disclosure', 'HIGH', 'requirements.txt', 'flask', '2.2.2', '2.2.5'),
  sca('GRYPE', 'CVE-2023-32681', 'Requests leaks Proxy-Authorization header', 'MEDIUM', 'requirements.txt', 'requests', '2.28.1', '2.31.0'),
  sca('TRIVY', 'CVE-2020-14343', 'PyYAML arbitrary code execution', 'CRITICAL', 'requirements.txt', 'pyyaml', '5.3.1', '5.4'),
  sca('TRIVY', 'CVE-2023-25577', 'Werkzeug multipart DoS', 'HIGH', 'requirements.txt', 'werkzeug', '2.2.2', '2.2.3'),
  code('SEMGREP', 'SAST', 'python.flask.security.injection.tainted-sql-string', 'Tainted SQL string in Flask route', 'CRITICAL', 'app/app.py'),
  code('SEMGREP', 'SAST', 'python.lang.security.deserialization.pickle.avoid-pickle', 'Unsafe pickle deserialization', 'HIGH', 'app/app.py'),
  code('SEMGREP', 'SAST', 'python.flask.security.audit.debug-enabled', 'Flask debug mode enabled', 'MEDIUM', 'app/app.py'),
  code('GITLEAKS', 'SECRET', 'generic-api-key', 'Hardcoded secret: Generic API key', 'MEDIUM', 'app/config.py'),
  code('TRIVY', 'IAC', 'AVD-KSV-0017', 'Kubernetes container runs privileged', 'HIGH', 'deploy/k8s/deployment.yaml'),
]

export const GO: Template[] = [
  sca('TRIVY', 'CVE-2023-39325', 'HTTP/2 rapid reset DoS in golang.org/x/net', 'HIGH', 'go.mod', 'golang.org/x/net', '0.10.0', '0.17.0'),
  sca('GRYPE', 'CVE-2022-41723', 'HPACK decoder DoS', 'HIGH', 'go.mod', 'golang.org/x/net', '0.4.0', '0.7.0'),
  sca('TRIVY', 'CVE-2023-45288', 'HTTP/2 CONTINUATION flood', 'MEDIUM', 'go.mod', 'golang.org/x/net', '0.17.0', '0.23.0'),
  code('SEMGREP', 'SAST', 'go.lang.security.audit.database.string-formatted-query', 'String-formatted SQL query', 'CRITICAL', 'internal/sqli/sqli.go'),
  code('SEMGREP', 'SAST', 'go.lang.security.audit.dangerous-exec-command', 'Command injection via exec.Command', 'HIGH', 'internal/cmdi/cmdi.go'),
  code('SEMGREP', 'SAST', 'go.lang.security.audit.crypto.use_of_weak_crypto', 'Use of weak cryptographic primitive', 'MEDIUM', 'internal/crypto/hash.go'),
  code('TRIVY', 'IAC', 'AVD-AWS-0086', 'S3 bucket does not block public ACLs', 'HIGH', 'infra/terraform/s3.tf'),
  code('TRUFFLEHOG', 'SECRET', 'trufflehog-github', 'Verified live secret: GitHub', 'CRITICAL', 'scripts/release.sh'),
]

export const SQL: Template[] = [
  code('SEMGREP', 'SAST', 'sfera.sql.grant-all-to-public', 'GRANT ALL ... TO PUBLIC on ledger schema', 'CRITICAL', 'migrations/V3__grants.sql'),
  code('SEMGREP', 'SAST', 'sfera.sql.password-in-ddl', 'Database role created with plaintext password', 'HIGH', 'migrations/V1__roles.sql'),
  code('SEMGREP', 'SAST', 'sfera.sql.superuser-role', 'Application role has SUPERUSER', 'HIGH', 'migrations/V1__roles.sql'),
  code('SEMGREP', 'SAST', 'sfera.sql.row-level-security-disabled', 'Row level security disabled on accounts table', 'HIGH', 'migrations/V7__accounts.sql'),
  code('SEMGREP', 'SAST', 'sfera.data.ssl-disabled-connection', 'Database connection with sslmode=disable', 'MEDIUM', 'flyway.conf'),
  code('GITLEAKS', 'SECRET', 'generic-api-key', 'Hardcoded secret: replication password', 'MEDIUM', 'scripts/replica-setup.sql'),
]

export const DATA: Template[] = [
  code('SEMGREP', 'SAST', 'sfera.data.credentials-in-connection-string', 'Warehouse credentials in connection string', 'HIGH', 'dags/load_transactions.py'),
  code('SEMGREP', 'SAST', 'sfera.python.sql-string-format', 'SQL built with f-string in ETL task', 'HIGH', 'dags/fraud_features.py'),
  code('SEMGREP', 'SAST', 'sfera.data.dbt-hardcoded-password', 'dbt profile contains a literal password', 'HIGH', 'profiles.yml'),
  code('SEMGREP', 'SAST', 'sfera.data.ssl-disabled-connection', 'Snowflake/Postgres connection without TLS', 'MEDIUM', 'dags/common/db.py'),
  sca('TRIVY', 'CVE-2023-25692', 'Apache Airflow Google provider command injection', 'HIGH', 'requirements.txt', 'apache-airflow-providers-google', '8.10.0', '8.11.0'),
  sca('GRYPE', 'CVE-2023-47248', 'PyArrow arbitrary code execution via IPC', 'CRITICAL', 'requirements.txt', 'pyarrow', '13.0.0', '14.0.1'),
  sca('TRIVY', 'CVE-2024-28219', 'Pillow buffer overflow', 'MEDIUM', 'requirements.txt', 'pillow', '10.1.0', '10.3.0'),
  code('TRUFFLEHOG', 'SECRET', 'trufflehog-snowflake', 'Possible secret: Snowflake', 'HIGH', 'dags/.env.example'),
  code('TRIVY', 'IAC', 'AVD-AWS-0132', 'S3 data lake bucket without encryption', 'HIGH', 'infra/datalake.tf'),
]

const DOCKER: Template[] = [...JAVA, ...NODE].filter((t) => t.category === 'CONTAINER')

export function poolFor(stack: LanguageStack): Template[] {
  switch (stack) {
    case 'JAVA_MAVEN': return JAVA
    case 'NODE_NPM': return NODE
    case 'PYTHON_PIP': return PYTHON
    case 'GO': return GO
    case 'SQL_DDL': return SQL
    case 'DATA_ENGINEERING': return DATA
    case 'DOCKER_ONLY': return DOCKER
    case 'POLYGLOT': return [...JAVA.slice(0, 5), ...NODE.slice(0, 5), ...PYTHON.slice(0, 4), ...DOCKER.slice(0, 2)]
  }
}

export const DETECTED: Record<LanguageStack, string> = {
  JAVA_MAVEN: 'Docker, Java/Maven', NODE_NPM: 'Docker, Node.js', PYTHON_PIP: 'Docker, Python', GO: 'Docker, Go',
  DOCKER_ONLY: 'Docker', SQL_DDL: 'DB migrations, SQL', DATA_ENGINEERING: 'Airflow, Python, SQL, dbt',
  POLYGLOT: 'Docker, Java/Maven, Node.js, Python',
}

export function describe(t: Template): string {
  switch (t.category) {
    case 'SCA': return `${t.pkg} ${t.installed} is affected by ${t.rule}. Upgrade to ${t.fixed ?? 'a patched release'}.`
    case 'CONTAINER': return `Container hardening issue detected in the image or Dockerfile: ${t.title}.`
    case 'IAC': return `Infrastructure configuration weakness: ${t.title}.`
    case 'SAST': return `Static analysis found a code pattern that is exploitable: ${t.title}. Validate input and use safe APIs.`
    case 'SECRET': return 'A credential was committed to source control. Rotate it and load it from a secrets manager.'
  }
}
