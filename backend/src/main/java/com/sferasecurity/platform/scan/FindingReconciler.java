package com.sferasecurity.platform.scan;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Pure deduplication logic, kept free of persistence so it can be unit-tested directly.
 *
 * <ul>
 *   <li>known OPEN fingerprint: bump last_seen_at, keep first_seen_at and due_date</li>
 *   <li>unknown fingerprint: new OPEN finding, due_date from the tenant SLA policy</li>
 *   <li>RESOLVED fingerprint seen again: regression, reopened with a fresh SLA clock</li>
 *   <li>OPEN finding absent from this scan: RESOLVED, but only for scanners that actually ran</li>
 * </ul>
 */
public final class FindingReconciler {

    public record Result(List<Finding> toSave, int created, int updated, int resolved) {
    }

    private FindingReconciler() {
    }

    public static Result reconcile(Tenant tenant, UUID componentId, UUID scanId, Collection<RawFinding> raw,
                                   Collection<Finding> existing, Set<ScannerType> scannersThatRan, Instant now) {
        Map<String, Finding> byFingerprint = new HashMap<>();
        existing.forEach(f -> byFingerprint.put(f.getFingerprint(), f));

        // Collapse duplicates inside the same report (e.g. one rule matching a file several times).
        Map<String, RawFinding> incoming = new LinkedHashMap<>();
        for (RawFinding r : raw) {
            incoming.putIfAbsent(Fingerprints.of(componentId, r), r);
        }

        List<Finding> toSave = new ArrayList<>();
        int created = 0;
        int updated = 0;
        int resolved = 0;

        for (Map.Entry<String, RawFinding> e : incoming.entrySet()) {
            RawFinding r = e.getValue();
            Finding f = byFingerprint.get(e.getKey());
            Instant due = now.plus(Duration.ofDays(tenant.slaDays(r.severity())));
            if (f == null) {
                f = new Finding(tenant.getId(), componentId, e.getKey(), r.scanner(), r.ruleId(), r.severity(), now, due);
                f.setLastScanId(scanId);
                created++;
            } else if (f.getStatus() == FindingStatus.RESOLVED) {
                f.reopen(now, due, scanId);
                f.setSeverity(r.severity());
                created++;
            } else {
                f.seenAgain(now, scanId);
                updated++;
            }
            f.describe(r.category(), r.title(), r.description(), r.filePath(), r.line(), r.packageName(),
                    r.installedVersion(), r.fixedVersion(), r.referenceUrl());
            toSave.add(f);
        }

        for (Finding f : existing) {
            if ((f.getStatus() == FindingStatus.OPEN || f.getStatus() == FindingStatus.ACCEPTED_RISK)
                    && scannersThatRan.contains(f.getScanner())
                    && !incoming.containsKey(f.getFingerprint())) {
                f.resolve(now);
                f.setLastScanId(scanId);
                toSave.add(f);
                resolved++;
            }
        }
        return new Result(toSave, created, updated, resolved);
    }
}
