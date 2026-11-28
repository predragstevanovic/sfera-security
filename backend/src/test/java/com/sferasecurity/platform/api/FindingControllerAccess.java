package com.sferasecurity.platform.api;

/** Test bridge to package-private helpers of {@link FindingController}. */
public final class FindingControllerAccess {
    private FindingControllerAccess() {
    }

    public static String cell(String v) {
        return FindingController.cell(v);
    }
}
