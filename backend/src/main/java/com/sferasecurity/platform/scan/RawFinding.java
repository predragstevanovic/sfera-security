package com.sferasecurity.platform.scan;

import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;

/** Scanner-agnostic finding, produced by the parsers before deduplication. */
public record RawFinding(
        ScannerType scanner,
        Category category,
        String ruleId,
        String title,
        String description,
        Severity severity,
        String filePath,
        Integer line,
        String packageName,
        String installedVersion,
        String fixedVersion,
        String referenceUrl) {

    public RawFinding {
        ruleId = ruleId == null || ruleId.isBlank() ? "unknown-rule" : ruleId;
        title = title == null || title.isBlank() ? ruleId : title;
    }
}
