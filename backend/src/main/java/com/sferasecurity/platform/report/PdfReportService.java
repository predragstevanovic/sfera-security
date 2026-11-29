package com.sferasecurity.platform.report;

import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import com.sferasecurity.platform.api.Dtos.SeverityCounts;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/** Renders the Sfera Security branded executive report (XHTML + CSS → PDF via OpenHTMLToPDF). */
@Service
public class PdfReportService {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("dd MMM yyyy").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATETIME = DateTimeFormatter.ofPattern("dd MMM yyyy HH:mm 'UTC'").withZone(ZoneOffset.UTC);
    private static final int MAX_ROWS = 250;
    /** The Sfera mark, embedded as a data URI so the PDF needs no external resources. */
    private static final String LOGO = logo();

    private static String logo() {
        try (var in = PdfReportService.class.getResourceAsStream("/brand/sfera-mark.png")) {
            return in == null ? "" : "data:image/png;base64," + java.util.Base64.getEncoder().encodeToString(in.readAllBytes());
        } catch (IOException e) {
            return "";
        }
    }

    public byte[] systemReport(Tenant tenant, SecuritySystem system, List<Component> components, List<Finding> findings,
                               List<Scan> recentScans) {
        Instant now = Instant.now();
        List<Finding> open = findings.stream().filter(f -> f.getStatus() == FindingStatus.OPEN).toList();
        Map<UUID, Component> byId = components.stream().collect(Collectors.toMap(Component::getId, c -> c));
        StringBuilder body = new StringBuilder();
        body.append(header("System security report", system.getName(), tenant, now));
        body.append("<p class='lead'>").append(esc(nz(system.getDescription(), "No description."))).append("</p>")
                .append("<p class='meta'>Owner: <b>").append(esc(nz(system.getOwner(), "—")))
                .append("</b> &#160;·&#160; Business criticality: <b>").append(system.getBusinessCriticality())
                .append("</b> &#160;·&#160; Components: <b>").append(components.size()).append("</b></p>");
        body.append(kpis(open, now));
        body.append(slaPolicy(tenant));

        body.append("<h2>Components</h2><table><thead><tr><th>Component</th><th>Type</th><th>Stack</th>")
                .append("<th>Source</th><th class='n'>Crit</th><th class='n'>High</th><th class='n'>Med</th>")
                .append("<th class='n'>Low</th><th>Last scan</th></tr></thead><tbody>");
        for (Component c : components) {
            SeverityCounts sc = SeverityCounts.of(open.stream().filter(f -> f.getComponentId().equals(c.getId())).toList());
            body.append("<tr><td><b>").append(esc(c.getName())).append("</b></td><td>").append(c.getComponentType())
                    .append("</td><td>").append(esc(nz(c.getDetectedStack(), c.getLanguageStack().name())))
                    .append("</td><td class='mono'>").append(esc(nz(c.getRepositoryUrl(), nz(c.getArchiveName(), "upload"))))
                    .append("</td>").append(countCells(sc)).append("<td class='nowrap'>")
                    .append(c.getLastScanAt() == null ? "never" : DATE.format(c.getLastScanAt())).append("</td></tr>");
        }
        body.append("</tbody></table>");
        body.append(findingsTable("Open findings by priority", open, byId, now));

        if (!recentScans.isEmpty()) {
            body.append("<h2>Recent scans</h2><table><thead><tr><th>Component</th><th>Status</th><th>Started</th>")
                    .append("<th class='n'>New</th><th class='n'>Resolved</th><th>Scanners</th></tr></thead><tbody>");
            for (Scan s : recentScans) {
                Component c = byId.get(s.getComponentId());
                body.append("<tr><td>").append(esc(c == null ? "—" : c.getName())).append("</td><td>").append(s.getStatus())
                        .append("</td><td>").append(DATETIME.format(s.getQueuedAt())).append("</td><td class='n'>")
                        .append(s.getNewFindings()).append("</td><td class='n'>").append(s.getResolvedFindings())
                        .append("</td><td class='small'>").append(esc(nz(s.getScannerSummary(), "—"))).append("</td></tr>");
            }
            body.append("</tbody></table>");
        }
        return render(body.toString());
    }

    public byte[] scanReport(Tenant tenant, SecuritySystem system, Component component, Scan scan, List<Finding> scanFindings) {
        Instant now = Instant.now();
        List<Finding> open = scanFindings.stream().filter(f -> f.getStatus() == FindingStatus.OPEN).toList();
        List<Finding> resolved = scanFindings.stream().filter(f -> f.getStatus() == FindingStatus.RESOLVED).toList();
        Map<UUID, Component> byId = Map.of(component.getId(), component);
        StringBuilder body = new StringBuilder();
        body.append(header("Scan report", component.getName(), tenant, now));
        String duration = scan.getStartedAt() != null && scan.getFinishedAt() != null
                ? Duration.between(scan.getStartedAt(), scan.getFinishedAt()).toSeconds() + " s" : "—";
        body.append("<table class='facts'><tbody>")
                .append(fact("System", system == null ? "—" : system.getName()))
                .append(fact("Source", nz(component.getRepositoryUrl(), nz(component.getArchiveName(), "upload"))))
                .append(fact("Detected stack", nz(component.getDetectedStack(), component.getLanguageStack().name())))
                .append(fact("Status", scan.getStatus().name()))
                .append(fact("Queued", DATETIME.format(scan.getQueuedAt())))
                .append(fact("Duration", duration))
                .append(fact("Triggered by", nz(scan.getTriggeredBy(), "system")))
                .append(fact("Scanners", nz(scan.getScannerSummary(), "—")))
                .append(fact("Result", scan.getNewFindings() + " new · " + scan.getUpdatedFindings() + " still open · "
                        + scan.getResolvedFindings() + " resolved"))
                .append("</tbody></table>");
        body.append(kpis(open, now));
        body.append(findingsTable("Open findings in this scan", open, byId, now));
        if (!resolved.isEmpty()) {
            body.append(findingsTable("Resolved by this scan", resolved, byId, now));
        }
        return render(body.toString());
    }

    private static String header(String kind, String subject, Tenant tenant, Instant now) {
        return "<div class='brand'><table class='bar'><tr><td><img class='logo' src='" + LOGO + "'/> <span class='name'>Sfera <span class='sec'>Security</span></span>"
                + "<div class='tag'>Application Security Posture Management</div></td><td class='right'>"
                + esc(tenant.getName()) + "<br/><span class='small'>Generated " + DATETIME.format(now) + "</span></td></tr></table></div>"
                + "<div class='kind'>" + esc(kind) + "</div><h1>" + esc(subject) + "</h1>";
    }

    private static String kpis(List<Finding> open, Instant now) {
        SeverityCounts c = SeverityCounts.of(open);
        long breached = open.stream().filter(f -> SlaStatus.of(f.getStatus(), f.getDueDate(), now) == SlaStatus.BREACHED).count();
        long atRisk = open.stream().filter(f -> SlaStatus.of(f.getStatus(), f.getDueDate(), now) == SlaStatus.AT_RISK).count();
        return "<table class='kpis'><tr>"
                + kpi("Open findings", c.total(), "total")
                + kpi("Critical", c.critical(), "crit")
                + kpi("High", c.high(), "high")
                + kpi("Medium", c.medium(), "med")
                + kpi("Low", c.low(), "low")
                + kpi("SLA breached", breached, "crit")
                + kpi("SLA at risk", atRisk, "high")
                + "</tr></table>";
    }

    private static String kpi(String label, long value, String cls) {
        return "<td class='kpi'><div class='v " + cls + "'>" + value + "</div><div class='l'>" + esc(label) + "</div></td>";
    }

    private static String slaPolicy(Tenant t) {
        return "<p class='meta'>SLA policy: Critical " + t.getSlaCriticalDays() + "d · High " + t.getSlaHighDays()
                + "d · Medium " + t.getSlaMediumDays() + "d · Low " + t.getSlaLowDays() + "d from first detection.</p>";
    }

    private static String findingsTable(String title, List<Finding> list, Map<UUID, Component> byId, Instant now) {
        List<Finding> sorted = list.stream()
                .sorted(Comparator.comparing(Finding::getSeverity).thenComparing(Finding::getDueDate))
                .toList();
        StringBuilder sb = new StringBuilder("<h2>").append(esc(title)).append(" <span class='count'>(")
                .append(list.size()).append(")</span></h2>");
        if (sorted.isEmpty()) {
            return sb.append("<p class='empty'>No findings.</p>").toString();
        }
        sb.append("<table><thead><tr><th>Severity</th><th>Finding</th><th>Component</th><th>Location</th>")
                .append("<th>Tool</th><th>Due</th><th>SLA</th></tr></thead><tbody>");
        for (Finding f : sorted.subList(0, Math.min(sorted.size(), MAX_ROWS))) {
            Component c = byId.get(f.getComponentId());
            SlaStatus sla = SlaStatus.of(f.getStatus(), f.getDueDate(), now);
            String location = f.getPackageName() != null
                    ? f.getPackageName() + " " + nz(f.getInstalledVersion(), "") + (f.getFixedVersion() != null ? " (fix: " + f.getFixedVersion() + ")" : "")
                    : nz(f.getFilePath(), "—") + (f.getLineNumber() != null ? ":" + f.getLineNumber() : "");
            sb.append("<tr><td><span class='sev ").append(f.getSeverity().name().toLowerCase()).append("'>")
                    .append(f.getSeverity()).append("</span></td><td><b>").append(esc(f.getTitle()))
                    .append("</b><br/><span class='mono small'>").append(esc(f.getRuleId())).append("</span></td><td>")
                    .append(esc(c == null ? "—" : c.getName())).append("</td><td class='mono small'>").append(esc(location))
                    .append("</td><td class='small'>").append(f.getScanner()).append(f.getCategory() == null ? "" : "<br/>" + f.getCategory())
                    .append("</td><td class='nowrap'>").append(DATE.format(f.getDueDate())).append("</td><td><span class='sla ")
                    .append(sla.name().toLowerCase()).append("'>").append(sla == SlaStatus.NONE ? "RESOLVED" : sla.name().replace('_', ' '))
                    .append("</span></td></tr>");
        }
        sb.append("</tbody></table>");
        if (sorted.size() > MAX_ROWS) {
            sb.append("<p class='meta'>Showing the ").append(MAX_ROWS).append(" highest-priority of ")
                    .append(sorted.size()).append(" findings. Export the full list from the Sfera console.</p>");
        }
        return sb.toString();
    }

    private static String countCells(SeverityCounts c) {
        return "<td class='n crit'>" + c.critical() + "</td><td class='n high'>" + c.high() + "</td><td class='n med'>"
                + c.medium() + "</td><td class='n low'>" + c.low() + "</td>";
    }

    private static String fact(String k, String v) {
        return "<tr><th>" + esc(k) + "</th><td>" + esc(v) + "</td></tr>";
    }

    private static byte[] render(String body) {
        String html = "<!DOCTYPE html><html><head><meta charset='utf-8'/><style>" + CSS + "</style></head><body>"
                + body + "<div class='footer'>Sfera Security · Confidential · generated automatically from scan data</div></body></html>";
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(html, null);
            builder.toStream(out);
            builder.run();
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("PDF rendering failed", e);
        }
    }

    static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> {
                    if (ch >= 0x20 || ch == '\n' || ch == '\t') {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static String nz(String s, String fallback) {
        return s == null || s.isBlank() ? fallback : s;
    }

    private static final String CSS = """
            @page { size: A4; margin: 16mm 14mm 18mm 14mm; }
            body { font-family: Helvetica, Arial, sans-serif; font-size: 9pt; color: #1e2433; }
            .brand { background: #ffffff; color: #3d4551; padding: 6px 2px 10px 2px; border-bottom: 3px solid #6cc24a; }
            .bar { width: 100%; border-collapse: collapse; }
            .bar td { border: none; padding: 0; color: #3d4551; vertical-align: middle; }
            .logo { width: 30px; height: 30px; vertical-align: middle; }
            .name { font-size: 19pt; font-weight: bold; vertical-align: middle; color: #3d4551; }
            .sec { color: #6cc24a; }
            .tag { font-size: 7.5pt; color: #6b7389; margin-top: 2px; }
            .right { text-align: right; font-size: 9pt; }
            .kind { margin-top: 16px; text-transform: uppercase; letter-spacing: 1.5px; font-size: 7.5pt; color: #4f9a2f; font-weight: bold; }
            h1 { font-size: 18pt; margin: 2px 0 6px 0; color: #0b1020; }
            h2 { font-size: 11.5pt; margin: 18px 0 6px 0; color: #0b1020; border-bottom: 1px solid #e3e6ef; padding-bottom: 3px; }
            .count { color: #8a91a6; font-weight: normal; }
            .lead { font-size: 10pt; color: #3a4258; margin: 0 0 4px 0; }
            .meta { color: #6b7389; font-size: 8pt; margin: 2px 0; }
            table { width: 100%; border-collapse: collapse; margin-top: 4px; }
            th { text-align: left; background: #f3f4f8; color: #4a5168; font-size: 7.5pt; text-transform: uppercase; padding: 5px 6px; }
            td { padding: 5px 6px; border-bottom: 1px solid #eceef4; vertical-align: top; }
            tr { page-break-inside: avoid; }
            .n { text-align: right; }
            .nowrap { white-space: nowrap; }
            .mono { font-family: Courier, monospace; }
            .small { font-size: 7.5pt; color: #5d657c; }
            .kpis { margin: 12px 0 4px 0; }
            .kpi { border: 1px solid #e3e6ef; text-align: center; padding: 8px 4px; }
            .kpi .v { font-size: 16pt; font-weight: bold; }
            .kpi .l { font-size: 7pt; color: #6b7389; text-transform: uppercase; }
            .total { color: #0b1020; } .crit { color: #d92d4a; } .high { color: #e8692c; } .med { color: #c99a06; } .low { color: #2f7fd6; }
            .sev { font-size: 7pt; font-weight: bold; padding: 2px 5px; border-radius: 3px; color: #fff; }
            .sev.critical { background: #d92d4a; } .sev.high { background: #e8692c; } .sev.medium { background: #d3a10a; } .sev.low { background: #2f7fd6; }
            .sla { font-size: 7pt; font-weight: bold; }
            .sla.breached { color: #d92d4a; } .sla.at_risk { color: #e8692c; } .sla.on_track { color: #1f9d63; } .sla.none { color: #6b7389; }
            .facts th { width: 26%; background: #f7f8fb; }
            .empty { color: #1f9d63; font-weight: bold; }
            .footer { margin-top: 18px; padding-top: 6px; border-top: 1px solid #e3e6ef; color: #8a91a6; font-size: 7pt; text-align: center; }
            """;
}
