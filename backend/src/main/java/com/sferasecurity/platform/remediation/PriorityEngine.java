package com.sferasecurity.platform.remediation;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.Criticality;
import com.sferasecurity.platform.domain.Types.Priority;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import java.time.Instant;

/**
 * Risk-based priority: not every CRITICAL is equally urgent. The score (0–100) blends
 * <ul>
 *   <li>technical severity,</li>
 *   <li>real-world exploitation (CISA KEV) and exploit probability (FIRST EPSS),</li>
 *   <li>business criticality of the owning system,</li>
 *   <li>live (verified) secrets and the current SLA state.</li>
 * </ul>
 * P1 ≥ 75 · P2 ≥ 55 · P3 ≥ 30 · P4 otherwise.
 */
public final class PriorityEngine {

    public record Result(int score, Priority priority) {
    }

    private PriorityEngine() {
    }

    public static Result score(Finding f, Criticality systemCriticality, Instant now) {
        double s = switch (f.getSeverity()) {
            case CRITICAL -> 55;
            case HIGH -> 38;
            case MEDIUM -> 20;
            case LOW -> 8;
        };
        if (f.isKev()) {
            s += 25;
        }
        if (f.getEpss() != null) {
            s += Math.min(1.0, Math.max(0.0, f.getEpss())) * 20;
        }
        if (systemCriticality != null) {
            s += switch (systemCriticality) {
                case CRITICAL -> 10;
                case HIGH -> 6;
                case MEDIUM -> 2;
                case LOW -> 0;
            };
        }
        if (f.getCategory() == Category.SECRET) {
            s += f.getTitle() != null && f.getTitle().startsWith("Verified live secret") ? 15 : 5;
        }
        SlaStatus sla = SlaStatus.of(f.getStatus(), f.getDueDate(), now);
        if (sla == SlaStatus.BREACHED) {
            s += 8;
        } else if (sla == SlaStatus.AT_RISK) {
            s += 4;
        }
        int score = (int) Math.round(Math.min(100, s));
        Priority p = score >= 75 ? Priority.P1 : score >= 55 ? Priority.P2 : score >= 30 ? Priority.P3 : Priority.P4;
        return new Result(score, p);
    }
}
