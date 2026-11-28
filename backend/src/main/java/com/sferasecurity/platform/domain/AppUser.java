package com.sferasecurity.platform.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "app_users")
public class AppUser {

    @Id
    private UUID id;
    private String email;
    private String fullName;
    private String passwordHash;
    private Instant createdAt;
    private Instant lastLoginAt;

    protected AppUser() {
    }

    public AppUser(String email, String fullName, String passwordHash) {
        this.id = UUID.randomUUID();
        this.email = email.trim().toLowerCase();
        this.fullName = fullName;
        this.passwordHash = passwordHash;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    public String getFullName() { return fullName; }
    public String getPasswordHash() { return passwordHash; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public void markLogin() { this.lastLoginAt = Instant.now(); }
}
