package com.sferasecurity.platform.repo;

/**
 * Marker for the repository package. Every tenant-owned repository exposes only
 * finders that take {@code tenantId}, so a caller cannot forget the isolation filter.
 */
public final class Repositories {
    private Repositories() {
    }
}
