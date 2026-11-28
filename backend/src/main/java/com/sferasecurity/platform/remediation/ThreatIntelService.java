package com.sferasecurity.platform.remediation;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.ThreatIntel;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ThreatIntelRepository;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Enriches CVE findings with free public threat intelligence:
 * CISA Known Exploited Vulnerabilities (actively exploited in the wild) and
 * FIRST EPSS (probability of exploitation in the next 30 days).
 */
@Service
public class ThreatIntelService {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelService.class);
    static final Pattern CVE = Pattern.compile("^CVE-\\d{4}-\\d{4,7}$");
    private static final String KEV_URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private static final String EPSS_URL = "https://api.first.org/data/v1/epss?cve=";
    private static final Duration KEV_TTL = Duration.ofHours(12);
    private static final Duration EPSS_TTL = Duration.ofHours(24);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private final ThreatIntelRepository intel;
    private final FindingRepository findings;
    private final TransactionTemplate tx;

    private volatile Map<String, String> kevCatalog = Map.of();
    private volatile Instant kevLoadedAt = Instant.EPOCH;

    public ThreatIntelService(ThreatIntelRepository intel, FindingRepository findings, TransactionTemplate tx) {
        this.intel = intel;
        this.findings = findings;
        this.tx = tx;
    }

    /** Refreshes intel for every CVE in the tenant's findings and stamps it onto those findings. */
    public int enrichTenant(UUID tenantId) {
        List<Finding> all = findings.findByTenantId(tenantId);
        Set<String> cves = all.stream().map(Finding::getRuleId).filter(r -> r != null && CVE.matcher(r).matches())
                .collect(Collectors.toCollection(TreeSet::new));
        if (cves.isEmpty()) {
            return 0;
        }
        Map<String, String> kev = kev();
        Map<String, ThreatIntel> cached = intel.findByCveIn(cves).stream()
                .collect(Collectors.toMap(ThreatIntel::getCve, Function.identity()));
        List<String> needEpss = cves.stream()
                .filter(c -> !cached.containsKey(c) || cached.get(c).getUpdatedAt().isBefore(Instant.now().minus(EPSS_TTL)))
                .limit(2000).toList();
        Map<String, double[]> epss = fetchEpss(needEpss);

        return tx.execute(s -> {
            Map<String, ThreatIntel> rows = new HashMap<>(cached);
            for (String cve : cves) {
                ThreatIntel row = rows.computeIfAbsent(cve, ThreatIntel::new);
                double[] e = epss.get(cve);
                if (needEpss.contains(cve) || kev.containsKey(cve) != row.isKev()) {
                    row.update(kev.containsKey(cve), kev.get(cve), e == null ? null : e[0], e == null ? null : e[1]);
                    intel.save(row);
                }
            }
            int changed = 0;
            for (Finding f : all) {
                ThreatIntel row = f.getRuleId() == null ? null : rows.get(f.getRuleId());
                if (row != null && (row.isKev() != f.isKev() || !java.util.Objects.equals(row.getEpss(), f.getEpss()))) {
                    f.applyIntel(row.isKev(), row.getEpss());
                    changed++;
                }
            }
            findings.saveAll(all);
            return changed;
        });
    }

    public Map<String, ThreatIntel> lookup(Set<String> cves) {
        return cves.isEmpty() ? Map.of() : intel.findByCveIn(cves).stream()
                .collect(Collectors.toMap(ThreatIntel::getCve, Function.identity()));
    }

    /** CVE id → date added to the KEV catalog. Cached in memory for 12 hours. */
    Map<String, String> kev() {
        if (kevLoadedAt.plus(KEV_TTL).isAfter(Instant.now()) && !kevCatalog.isEmpty()) {
            return kevCatalog;
        }
        try {
            HttpResponse<String> res = http.send(HttpRequest.newBuilder(URI.create(KEV_URL))
                    .timeout(Duration.ofSeconds(30)).header("Accept", "application/json").GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 200) {
                Map<String, String> map = new HashMap<>();
                for (JsonNode v : JSON.readTree(res.body()).path("vulnerabilities")) {
                    map.put(v.path("cveID").asString(), v.path("dateAdded").asString());
                }
                kevCatalog = Map.copyOf(map);
                kevLoadedAt = Instant.now();
                log.info("Loaded CISA KEV catalog: {} CVEs", map.size());
            }
        } catch (Exception e) {
            log.warn("CISA KEV download failed: {}", e.getMessage());
        }
        return kevCatalog;
    }

    private Map<String, double[]> fetchEpss(List<String> cves) {
        Map<String, double[]> out = new HashMap<>();
        for (int i = 0; i < cves.size(); i += 80) {
            List<String> batch = new ArrayList<>(cves.subList(i, Math.min(cves.size(), i + 80)));
            try {
                String q = URLEncoder.encode(String.join(",", batch), StandardCharsets.UTF_8);
                HttpResponse<String> res = http.send(HttpRequest.newBuilder(URI.create(EPSS_URL + q + "&limit=100"))
                        .timeout(Duration.ofSeconds(20)).GET().build(), HttpResponse.BodyHandlers.ofString());
                if (res.statusCode() != 200) {
                    continue;
                }
                for (JsonNode d : JSON.readTree(res.body()).path("data")) {
                    out.put(d.path("cve").asString(), new double[] {
                            Double.parseDouble(d.path("epss").asString("0")),
                            Double.parseDouble(d.path("percentile").asString("0"))});
                }
            } catch (Exception e) {
                log.warn("EPSS lookup failed: {}", e.getMessage());
            }
        }
        return out;
    }
}
