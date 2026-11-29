package com.sferasecurity.platform.fix;

import java.util.List;
import java.util.UUID;

/**
 * What Sfera proposes for one finding. {@code patch} is a unified diff when the fix is
 * mechanical (dependency bump); otherwise the plan is guidance only.
 */
public record FixPlan(UUID findingId, Strategy strategy, boolean automated, String summary, List<String> steps,
                      String filePath, String fromVersion, String toVersion, String patch,
                      boolean pullRequestAvailable, String pullRequestHint) {

    public enum Strategy { DEPENDENCY_UPGRADE, BASE_IMAGE_UPGRADE, CODE_CHANGE, SECRET_ROTATION, CONFIG_CHANGE }

    /** How the user wants to carry out the fix. */
    public enum Mode { PULL_REQUEST, MANUAL }

    public record ApplyRequest(Mode mode) {
    }

    /** {@code coveredFindings}: every open finding of the same package that this fix also resolves. */
    public record ApplyResult(Mode mode, String pullRequestUrl, String branch, java.util.List<UUID> coveredFindings) {
    }
}
