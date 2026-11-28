package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.ComponentRequest;
import com.sferasecurity.platform.api.Dtos.ComponentView;
import com.sferasecurity.platform.api.Dtos.SeverityCounts;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.SourceType;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import com.sferasecurity.platform.scan.ScanService;
import com.sferasecurity.platform.scan.SourceFetcher;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class ComponentController {

    /** Folders skipped on upload: dependencies and VCS internals are re-resolved by the scanners. */
    private static final List<String> SKIPPED_DIRS = List.of("node_modules/", ".git/", "target/", "build/",
            "dist/", ".venv/", "venv/", "__pycache__/", ".idea/", ".gradle/");
    private static final int MAX_FOLDER_FILES = 20_000;

    private final ComponentRepository components;
    private final SystemRepository systems;
    private final FindingRepository findings;
    private final ScanRepository scans;
    private final ScanService scanService;
    private final AuditService audit;

    public ComponentController(ComponentRepository components, SystemRepository systems, FindingRepository findings,
                               ScanRepository scans, ScanService scanService, AuditService audit) {
        this.components = components;
        this.systems = systems;
        this.findings = findings;
        this.scans = scans;
        this.scanService = scanService;
        this.audit = audit;
    }

    @GetMapping("/components")
    @Transactional(readOnly = true)
    public List<ComponentView> all() {
        UUID tenant = CurrentUser.get().tenantId();
        return views(tenant, components.findByTenantIdOrderByName(tenant));
    }

    @GetMapping("/systems/{systemId}/components")
    @Transactional(readOnly = true)
    public List<ComponentView> forSystem(@PathVariable UUID systemId) {
        UUID tenant = CurrentUser.get().tenantId();
        system(systemId, tenant);
        return views(tenant, components.findByTenantIdAndSystemIdOrderByName(tenant, systemId));
    }

    /** Creates a component. A GitHub-linked component is scanned automatically right away. */
    @PostMapping("/systems/{systemId}/components")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ComponentView create(@PathVariable UUID systemId, @Valid @RequestBody ComponentRequest req,
                                @RequestParam(defaultValue = "true") boolean autoScan) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        system(systemId, user.tenantId());
        String url = validateSource(req);
        Component draft = new Component(user.tenantId(), systemId, req.name().trim(), req.componentType(),
                req.languageStack(), req.sourceType(), url, blankToNull(req.branch()));
        draft.setScanCadence(req.scanCadence());
        Component c = components.save(draft);
        audit.record(user, "COMPONENT_CREATED", "COMPONENT", c.getId(), c.getName() + (url == null ? "" : " · " + url));
        if (autoScan && c.getSourceType() == SourceType.GITHUB) {
            Scan scan = scanService.trigger(user.tenantId(), c.getId(), user.email());
            audit.record(user, "SCAN_TRIGGERED", "SCAN", scan.getId(), "Automatic scan of " + c.getName());
        }
        return views(user.tenantId(), List.of(c)).getFirst();
    }

    @PutMapping("/components/{id}")
    @Transactional
    public ComponentView update(@PathVariable UUID id, @Valid @RequestBody ComponentRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Component c = load(id, user.tenantId());
        if (req.sourceType() != c.getSourceType()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Source type cannot be changed");
        }
        c.setName(req.name().trim());
        c.setComponentType(req.componentType());
        c.setLanguageStack(req.languageStack());
        c.setRepositoryUrl(validateSource(req));
        c.setBranch(blankToNull(req.branch()));
        c.setScanCadence(req.scanCadence());
        audit.record(user, "COMPONENT_UPDATED", "COMPONENT", c.getId(), c.getName());
        return views(user.tenantId(), List.of(c)).getFirst();
    }

    @DeleteMapping("/components/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Component c = load(id, user.tenantId());
        components.delete(c);
        audit.record(user, "COMPONENT_DELETED", "COMPONENT", c.getId(), c.getName());
    }

    /**
     * Uploads source code and immediately starts a scan. Accepts either one {@code .zip} archive
     * ({@code file}) or a whole folder picked in the browser ({@code files} + their relative {@code paths}).
     */
    @PostMapping(path = "/components/{id}/upload", consumes = "multipart/form-data")
    @Transactional
    public ComponentView upload(@PathVariable UUID id,
                                @RequestParam(value = "file", required = false) MultipartFile archive,
                                @RequestParam(value = "files", required = false) List<MultipartFile> files,
                                @RequestParam(value = "paths", required = false) List<String> paths,
                                @RequestParam(defaultValue = "true") boolean autoScan) throws IOException {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Component c = load(id, user.tenantId());
        if (c.getSourceType() != SourceType.ARCHIVE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Component is linked to a repository");
        }
        Path target = scanService.archivePath(user.tenantId(), c.getId());
        Files.createDirectories(target.getParent());
        String label;
        if (archive != null && !archive.isEmpty()) {
            label = storeZip(archive, target);
        } else if (files != null && !files.isEmpty()) {
            label = storeFolder(files, paths, target);
        } else {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Choose a .zip archive or a folder to upload");
        }
        c.setArchiveName(label);
        audit.record(user, "SOURCE_UPLOADED", "COMPONENT", c.getId(), label);
        if (autoScan) {
            Scan scan = scanService.trigger(user.tenantId(), c.getId(), user.email());
            audit.record(user, "SCAN_TRIGGERED", "SCAN", scan.getId(), "Automatic scan after upload of " + label);
        }
        return views(user.tenantId(), List.of(c)).getFirst();
    }

    private static String storeZip(MultipartFile file, Path target) throws IOException {
        String name = file.getOriginalFilename() == null ? "source.zip"
                : Path.of(file.getOriginalFilename()).getFileName().toString();
        if (!name.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only .zip archives are supported");
        }
        try (InputStream in = file.getInputStream()) {
            byte[] magic = in.readNBytes(2);
            if (magic.length < 2 || magic[0] != 'P' || magic[1] != 'K') {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "File is not a valid zip archive");
            }
        }
        try (InputStream in = file.getInputStream()) {
            Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return name;
    }

    /** Packs an uploaded folder into the component's zip, normalising and validating every path. */
    private static String storeFolder(List<MultipartFile> files, List<String> paths, Path target) throws IOException {
        if (files.size() > MAX_FOLDER_FILES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Folder has more than " + MAX_FOLDER_FILES + " files");
        }
        String root = null;
        int stored = 0;
        Path tmp = Files.createTempFile(target.getParent(), "upload", ".zip");
        try (OutputStream out = Files.newOutputStream(tmp); ZipOutputStream zip = new ZipOutputStream(out)) {
            for (int i = 0; i < files.size(); i++) {
                MultipartFile f = files.get(i);
                String raw = paths != null && i < paths.size() ? paths.get(i) : f.getOriginalFilename();
                String rel = raw == null ? "" : raw.replace('\\', '/');
                while (rel.startsWith("/")) {
                    rel = rel.substring(1);
                }
                if (rel.isBlank() || rel.contains("../") || rel.startsWith("..") || rel.contains(":")) {
                    continue;
                }
                String lower = "/" + rel.toLowerCase(Locale.ROOT);
                if (SKIPPED_DIRS.stream().anyMatch(d -> lower.contains("/" + d))) {
                    continue;
                }
                if (root == null) {
                    root = rel.contains("/") ? rel.substring(0, rel.indexOf('/')) : "upload";
                }
                zip.putNextEntry(new ZipEntry(rel));
                try (InputStream in = f.getInputStream()) {
                    in.transferTo(zip);
                }
                zip.closeEntry();
                stored++;
            }
        }
        if (stored == 0) {
            Files.deleteIfExists(tmp);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The folder contained no scannable files");
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        return root + "/ (" + stored + " files)";
    }

    private String validateSource(ComponentRequest req) {
        if (req.sourceType() == SourceType.GITHUB) {
            String url = req.repositoryUrl() == null ? "" : req.repositoryUrl().trim();
            if (!SourceFetcher.ALLOWED_REPO.matcher(url).matches()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Use a public HTTPS repository URL, e.g. https://github.com/owner/repo");
            }
            return url;
        }
        return null;
    }

    private List<ComponentView> views(UUID tenant, List<Component> list) {
        if (list.isEmpty()) {
            return List.of();
        }
        Map<UUID, SecuritySystem> sys = systems.findByTenantIdOrderByName(tenant).stream()
                .collect(Collectors.toMap(SecuritySystem::getId, s -> s));
        Map<UUID, List<Finding>> open = findings.findByTenantIdAndComponentIdInAndStatus(tenant,
                        list.stream().map(Component::getId).toList(), FindingStatus.OPEN).stream()
                .collect(Collectors.groupingBy(Finding::getComponentId));
        return list.stream().map(c -> {
            List<Scan> last = scans.findByTenantIdAndComponentIdOrderByQueuedAtDesc(tenant, c.getId(), PageRequest.of(0, 1));
            SecuritySystem s = sys.get(c.getSystemId());
            return new ComponentView(c.getId(), c.getSystemId(), s == null ? "—" : s.getName(), c.getName(),
                    c.getComponentType(), c.getLanguageStack(), c.getDetectedStack(), c.getSourceType(),
                    c.getRepositoryUrl(), c.getBranch(), c.getArchiveName(), c.getCreatedAt(), c.getLastScanAt(),
                    SeverityCounts.of(open.getOrDefault(c.getId(), List.of())),
                    last.isEmpty() ? null : last.getFirst().getStatus(), c.getScanCadence());
        }).toList();
    }

    private void system(UUID id, UUID tenant) {
        systems.findByIdAndTenantId(id, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "System not found"));
    }

    private Component load(UUID id, UUID tenant) {
        return components.findByIdAndTenantId(id, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Component not found"));
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
