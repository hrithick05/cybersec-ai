package com.aegismesh.backend.report;

import com.aegismesh.backend.alert.dto.ApiError;
import com.lowagie.text.Document;
import com.lowagie.text.DocumentException;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.FontFactory;
import com.lowagie.text.PageSize;
import com.lowagie.text.Paragraph;
import com.lowagie.text.Phrase;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class ReportPdfService {

    private static final Color NAVY = new Color(17, 34, 57);
    private static final Color MUTED = new Color(92, 107, 124);
    private static final Color LINE = new Color(218, 226, 234);
    private static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'")
                    .withZone(ZoneOffset.UTC);

    public byte[] render(ReportResponse report) {
        try (ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            Document document = new Document(PageSize.A4, 42, 42, 42, 42);
            PdfWriter.getInstance(document, output);
            document.open();
            addHeader(document, report);
            addSection(document, "Executive summary", report.report().executiveSummary());
            addSection(document, "Attack description", report.report().attackDescription());
            addMitre(document, report.report().mitreMapping());
            addTimeline(document, report.report().timeline());
            addList(document, "Affected assets", report.report().affectedAssets());
            addList(document, "Actions taken", report.report().actionsTaken());
            addRecommendations(document, report.report().recommendations());
            if (report.report().threatIntelligence() != null) {
                addSection(document, "Threat intelligence", report.report().threatIntelligence());
            }
            if (report.report().riskAssessment() != null) {
                addSection(document, "Risk assessment", report.report().riskAssessment());
            }
            addList(document, "Lessons learned", report.report().lessonsLearned());
            addList(document, "Data gaps", report.report().dataGaps());
            document.close();
            return output.toByteArray();
        } catch (DocumentException ex) {
            throw new IllegalStateException("Could not generate incident report PDF", ex);
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("Could not close incident report PDF output", ex);
        }
    }

    private static void addHeader(Document document, ReportResponse report)
            throws DocumentException {
        Paragraph brand = new Paragraph(
                "AEGISMESH  /  SECURITY OPERATIONS",
                font(Font.BOLD, 9, MUTED));
        brand.setSpacingAfter(8);
        document.add(brand);

        PdfPTable heading = new PdfPTable(new float[] {4.2f, 1.2f});
        heading.setWidthPercentage(100);
        PdfPCell title = cell(new Phrase("Incident Response Report",
                font(Font.BOLD, 20, NAVY)));
        title.setPadding(0);
        title.setBorder(0);
        heading.addCell(title);

        PdfPCell severity = cell(new Phrase(report.severity(),
                font(Font.BOLD, 10, Color.WHITE)));
        severity.setBackgroundColor(severityColor(report.severity()));
        severity.setHorizontalAlignment(Element.ALIGN_CENTER);
        severity.setVerticalAlignment(Element.ALIGN_MIDDLE);
        severity.setPadding(8);
        heading.addCell(severity);
        document.add(heading);

        Paragraph metadata = new Paragraph(
                report.incidentPublicId() + "  |  " + report.incidentTitle()
                        + "  |  " + report.incidentStatus()
                        + "  |  Generated " + TIMESTAMP.format(report.createdAt()),
                font(Font.NORMAL, 9, MUTED));
        metadata.setSpacingBefore(7);
        metadata.setSpacingAfter(14);
        document.add(metadata);
    }

    private static void addSection(Document document, String title, String body)
            throws DocumentException {
        addSectionTitle(document, title);
        Paragraph paragraph = new Paragraph(body, font(Font.NORMAL, 10, NAVY));
        paragraph.setLeading(14);
        paragraph.setSpacingAfter(7);
        document.add(paragraph);
    }

    private static void addMitre(Document document, ReportMitreMapping mapping)
            throws DocumentException {
        addSectionTitle(document, "MITRE ATT&CK mapping");
        String text = mapping.techniqueId() == null
                ? "No technique mapped"
                : mapping.techniqueId()
                        + (mapping.tactic() == null ? "" : "  |  " + mapping.tactic());
        if (mapping.rationale() != null && !mapping.rationale().isBlank()) {
            text += "\n" + mapping.rationale();
        }
        addBody(document, text);
    }

    private static void addTimeline(
            Document document, List<ReportTimelineEvent> events
    ) throws DocumentException {
        addSectionTitle(document, "Incident timeline");
        if (events.isEmpty()) {
            addBody(document, "No timestamped events are available.");
            return;
        }
        PdfPTable table = new PdfPTable(new float[] {1.8f, 4.2f});
        table.setWidthPercentage(100);
        table.setHeaderRows(1);
        table.addCell(headerCell("Timestamp (UTC)"));
        table.addCell(headerCell("Event"));
        for (ReportTimelineEvent event : events) {
            table.addCell(bodyCell(TIMESTAMP.format(event.timestamp()), true));
            table.addCell(bodyCell(event.event(), false));
        }
        document.add(table);
    }

    private static void addRecommendations(
            Document document, List<ReportRecommendation> recommendations
    ) throws DocumentException {
        addSectionTitle(document, "Prioritized recommendations");
        if (recommendations.isEmpty()) {
            addBody(document, "No recommendations recorded.");
            return;
        }
        PdfPTable table = new PdfPTable(new float[] {1, 3.1f, 3.1f});
        table.setWidthPercentage(100);
        table.setHeaderRows(1);
        table.addCell(headerCell("Priority"));
        table.addCell(headerCell("Recommendation"));
        table.addCell(headerCell("Rationale"));
        for (ReportRecommendation recommendation : recommendations) {
            table.addCell(bodyCell(recommendation.priority(), true));
            table.addCell(bodyCell(recommendation.recommendation(), false));
            table.addCell(bodyCell(recommendation.rationale(), false));
        }
        document.add(table);
    }

    private static void addList(Document document, String title, List<String> items)
            throws DocumentException {
        addSectionTitle(document, title);
        if (items.isEmpty()) {
            addBody(document, "None recorded.");
            return;
        }
        for (String item : items) {
            Paragraph paragraph = new Paragraph("-  " + item, font(Font.NORMAL, 10, NAVY));
            paragraph.setIndentationLeft(8);
            paragraph.setSpacingAfter(3);
            document.add(paragraph);
        }
    }

    private static void addSectionTitle(Document document, String title)
            throws DocumentException {
        Paragraph heading = new Paragraph(title, font(Font.BOLD, 12, NAVY));
        heading.setSpacingBefore(10);
        heading.setSpacingAfter(5);
        document.add(heading);
    }

    private static void addBody(Document document, String body) throws DocumentException {
        Paragraph paragraph = new Paragraph(body, font(Font.NORMAL, 10, NAVY));
        paragraph.setLeading(14);
        paragraph.setSpacingAfter(7);
        document.add(paragraph);
    }

    private static PdfPCell headerCell(String value) {
        PdfPCell cell = cell(new Phrase(value, font(Font.BOLD, 9, Color.WHITE)));
        cell.setBackgroundColor(NAVY);
        cell.setPadding(7);
        return cell;
    }

    private static PdfPCell bodyCell(String value, boolean mono) {
        PdfPCell cell = cell(new Phrase(value, font(Font.NORMAL, 9, NAVY)));
        cell.setPadding(7);
        cell.setBorderColor(LINE);
        if (mono) {
            cell.setNoWrap(true);
        }
        return cell;
    }

    private static PdfPCell cell(Phrase phrase) {
        PdfPCell cell = new PdfPCell(phrase);
        cell.setBorderColor(LINE);
        return cell;
    }

    private static Font font(int style, float size, Color color) {
        return FontFactory.getFont(FontFactory.HELVETICA, size, style, color);
    }

    private static Color severityColor(String severity) {
        return switch (severity) {
            case "CRITICAL" -> new Color(185, 28, 28);
            case "HIGH" -> new Color(194, 65, 12);
            case "MEDIUM" -> new Color(161, 98, 7);
            case "LOW" -> new Color(21, 128, 61);
            default -> new Color(71, 85, 105);
        };
    }
}
