package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.SavedView;
import com.sferasecurity.platform.repo.SavedViewRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Personal saved filters of the findings page; private to each user within a tenant. */
@RestController
@RequestMapping("/api/views")
public class SavedViewController {

    public record ViewRequest(@NotBlank @Size(max = 120) String name, @NotBlank @Size(max = 2000) String query) {
    }

    public record ViewDto(UUID id, String name, String query, Instant createdAt) {
    }

    private final SavedViewRepository views;

    public SavedViewController(SavedViewRepository views) {
        this.views = views;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<ViewDto> list() {
        CurrentUser u = CurrentUser.get();
        return views.findByTenantIdAndUserIdOrderByName(u.tenantId(), u.userId()).stream().map(SavedViewController::dto).toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ViewDto create(@Valid @RequestBody ViewRequest req) {
        CurrentUser u = CurrentUser.get();
        if (views.findByTenantIdAndUserIdOrderByName(u.tenantId(), u.userId()).size() >= 50) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Limit of 50 saved views reached");
        }
        return dto(views.save(new SavedView(u.tenantId(), u.userId(), req.name().trim(), sanitize(req.query()))));
    }

    @PutMapping("/{id}")
    @Transactional
    public ViewDto update(@PathVariable UUID id, @Valid @RequestBody ViewRequest req) {
        SavedView v = load(id);
        v.update(req.name().trim(), sanitize(req.query()));
        return dto(v);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        views.delete(load(id));
    }

    private SavedView load(UUID id) {
        CurrentUser u = CurrentUser.get();
        return views.findByIdAndTenantIdAndUserId(id, u.tenantId(), u.userId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "View not found"));
    }

    /** Stored as a plain query string; paging is dropped so a view always opens on page one. */
    private static String sanitize(String query) {
        String q = query.startsWith("?") ? query.substring(1) : query;
        return String.join("&", java.util.Arrays.stream(q.split("&"))
                .filter(p -> !p.isBlank() && !p.startsWith("page=")).toList());
    }

    private static ViewDto dto(SavedView v) {
        return new ViewDto(v.getId(), v.getName(), v.getQuery(), v.getCreatedAt());
    }
}
