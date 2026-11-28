# syntax=docker/dockerfile:1.7
# Sfera Security backend + scan worker: Spring Boot 4 on Java 21, with every free scanner baked in.

# ── Build: Maven + JDK 21, dependency layer cached separately from sources ────────────────
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -B -q dependency:go-offline
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -B -q package -DskipTests \
 && java -Djarmode=tools -jar target/sfera-platform.jar extract --layers --launcher --destination /layers

# ── Scanner binaries (Trivy, Grype, Gitleaks, TruffleHog) for the target architecture ─────
FROM debian:bookworm-slim AS scanners
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; mkdir -p /out; \
    curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /out; \
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /out; \
    curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /out; \
    GL_VER="$(curl -sSfI https://github.com/gitleaks/gitleaks/releases/latest | grep -i '^location:' | sed -E 's#.*/v([0-9.]+).*#\1#' | tr -d '\r')"; \
    case "${TARGETARCH:-amd64}" in arm64) GL_ARCH=arm64 ;; *) GL_ARCH=x64 ;; esac; \
    curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GL_VER}/gitleaks_${GL_VER}_linux_${GL_ARCH}.tar.gz" \
      | tar -xz -C /out gitleaks; \
    /out/trivy --version; /out/grype version; /out/gitleaks version; /out/trufflehog --version

# ── Runtime: JRE 21 + git + Python (Semgrep OSS) + scanner binaries, non-root ─────────────
FROM eclipse-temurin:21-jre-jammy
RUN apt-get update && apt-get install -y --no-install-recommends git python3 python3-venv ca-certificates wget \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
 && semgrep --version
COPY --from=scanners /out/ /usr/local/bin/
RUN groupadd -r app && useradd -r -g app -m -d /home/app app \
 && mkdir -p /data/uploads /data/cache /tmp/scans && chown -R app:app /data /tmp/scans
WORKDIR /app
COPY --from=build /layers/dependencies/ ./
COPY --from=build /layers/spring-boot-loader/ ./
COPY --from=build /layers/snapshot-dependencies/ ./
COPY --from=build /layers/application/ ./
USER app
EXPOSE 8080
ENV HOME=/home/app \
    TRIVY_CACHE_DIR=/data/cache/trivy \
    GRYPE_DB_CACHE_DIR=/data/cache/grype \
    SEMGREP_SEND_METRICS=off \
    UPLOAD_DIR=/data/uploads \
    SCAN_WORK_DIR=/tmp/scans \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=40.0 -XX:+UseSerialGC -XX:+ExitOnOutOfMemoryError"
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=90s \
  CMD wget -qO- http://127.0.0.1:8080/actuator/health/readiness || exit 1
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
