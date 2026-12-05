# report_generator.py - Forensic Report Generator for ForenSync
# Generates HTML and PDF case reports from the SQLite database.
# Uses reportlab for PDF generation (falls back gracefully if not installed).
# Compatible with Python 3.9 (Rule 1).

import os
import html
import json
from datetime import datetime, timezone, timedelta

IST_TZ = timezone(timedelta(hours=5, minutes=30))


def _format_ist(value):
    """Convert a UTC ISO-8601 string or datetime into an IST display string."""
    if not value:
        return 'N/A'
    if isinstance(value, str):
        text = value.strip()
        if not text or text == 'N/A':
            return 'N/A'
        try:
            if text.endswith('Z'):
                text = text[:-1] + '+00:00'
            dt = datetime.fromisoformat(text)
        except ValueError:
            return value
    elif isinstance(value, datetime):
        dt = value
    else:
        return str(value)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ist_dt = dt.astimezone(IST_TZ)
    hour_12 = ist_dt.strftime('%I').lstrip('0') or '12'
    return '{0}, {1}:{2} {3} IST'.format(
        ist_dt.strftime('%d/%m/%Y'),
        hour_12,
        ist_dt.strftime('%M:%S'),
        ist_dt.strftime('%p')
    )


# =============================================================================
# SHARED ANALYSIS PARSER HELPER
# =============================================================================

def _extract_analysis_findings(evidence_dicts):
    """Parse analysis_results JSON across evidence items for reports."""
    findings = []
    for ev in evidence_dicts:
        raw = ev.get('analysis_results')
        if not raw:
            continue
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        analyses = parsed.get('analyses') if isinstance(parsed.get('analyses'), dict) else {}
        if not analyses:
            analyses = {parsed.get('plugin', 'Forensic Analysis'): parsed.get('summary', {})}
        for p_name, p_summary in analyses.items():
            s_dict = dict(p_summary) if isinstance(p_summary, dict) else {}
            carved_for_tool = s_dict.pop('carved_files', None)
            if carved_for_tool is None and p_name in ('File Carver', 'Foremost', 'Scalpel', 'PhotoRec'):
                carved_for_tool = parsed.get('carved_files', [])
            findings.append({
                'filename': ev.get('original_filename', 'N/A'),
                'plugin': p_name,
                'summary': s_dict,
                'carved_count': parsed.get('carved_count', len(carved_for_tool or [])),
                'carved_files': carved_for_tool or []
            })
    return findings


# =============================================================================
# HTML REPORT GENERATOR
# =============================================================================

def generate_html_report(case, evidence_list, audit_logs, output_dir):
    """
    Generate a self-contained HTML forensic case report.

    Args:
        case: Case model instance (or dict with same keys from to_dict())
        evidence_list: List of Evidence model instances or dicts
        audit_logs: List of AuditLog model instances or dicts
        output_dir: Directory where the report file will be saved

    Returns:
        str: Absolute path to the generated HTML file.
    """
    os.makedirs(output_dir, exist_ok=True)

    # Normalize to dicts if model instances are passed
    if hasattr(case, 'to_dict'):
        case_data = case.to_dict()
    else:
        case_data = case

    evidence_dicts = []
    for e in evidence_list:
        if hasattr(e, 'to_dict'):
            evidence_dicts.append(e.to_dict())
        else:
            evidence_dicts.append(e)

    log_dicts = []
    for log in audit_logs:
        if hasattr(log, 'to_dict'):
            log_dicts.append(log.to_dict())
        else:
            log_dicts.append(log)

    esc = lambda v: html.escape(str(v if v is not None else ''), quote=True)

    # Build evidence rows HTML
    evidence_rows = ''
    for ev in evidence_dicts:
        analysis_badge = (
            '<span style="color:#27ae60;font-weight:bold;">&#10003; Analyzed</span>'
            if ev.get('analysis_status') == 'completed'
            else '<span style="color:#e67e22;">Pending</span>'
        )
        evidence_rows += '''
        <tr>
            <td>{original_filename}</td>
            <td>{file_size_human}</td>
            <td><code style="font-size:11px;">{md5_hash}</code></td>
            <td><code style="font-size:11px;">{sha256_hash}</code></td>
            <td>{uploaded_at}</td>
            <td>{analysis_badge}</td>
        </tr>'''.format(
            original_filename=esc(ev.get('original_filename', 'N/A')),
            file_size_human=esc(ev.get('file_size_human', 'N/A')),
            md5_hash=esc(ev.get('md5_hash', 'N/A')),
            sha256_hash=esc(ev.get('sha256_hash', 'N/A')),
            uploaded_at=esc(_format_ist(ev.get('uploaded_at'))),
            analysis_badge=analysis_badge
        )

    # Build audit log rows HTML
    audit_rows = ''
    for log in log_dicts[-50:]:  # Show last 50 entries
        audit_rows += '''
        <tr>
            <td>{timestamp}</td>
            <td><strong>{action}</strong></td>
            <td>{resource_type}</td>
            <td>{resource_id}</td>
        </tr>'''.format(
            timestamp=esc(_format_ist(log.get('timestamp')) if log.get('timestamp') else ''),
            action=esc(log.get('action', '')),
            resource_type=esc(log.get('resource_type', '')),
            resource_id=esc(log.get('resource_id', ''))
        )

    # Build recovered findings HTML
    findings = _extract_analysis_findings(evidence_dicts)
    findings_html = ''
    for item in findings:
        summary_str = ', '.join(
            '{0}: {1}'.format(esc(k), esc(v))
            for k, v in (item.get('summary') or {}).items()
        ) or 'Completed'
        findings_html += '<p style="margin:8px 0;"><strong>{0}</strong> ({1}) &mdash; {2}</p>'.format(
            esc(item['filename']), esc(item['plugin']), summary_str
        )
        carved = item.get('carved_files') or []
        if carved:
            rows = ''
            for cf in carved[:50]:
                offset_val = cf.get('offset_start')
                offset_hex = '0x{0:X}'.format(offset_val) if isinstance(offset_val, int) else 'N/A'
                rows += '<tr><td>{0}</td><td>{1}</td><td><code>{2}</code></td><td>{3}</td></tr>'.format(
                    esc(cf.get('output_filename', 'N/A')),
                    esc(cf.get('type', 'N/A')),
                    esc(offset_hex),
                    esc(cf.get('size_human', 'N/A'))
                )
            findings_html += (
                '<table><thead><tr><th>Carved Filename</th><th>Type</th><th>Offset</th><th>Size</th></tr></thead>'
                '<tbody>{0}</tbody></table>'.format(rows)
            )
    if not findings_html:
        findings_html = '<p style="color:#aaa;">No analysis or carving findings recorded yet.</p>'

    generated_at = _format_ist(datetime.now(IST_TZ))

    html_content = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ForenSync Forensic Case Report — {case_number}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            font-size: 13px;
            color: #1a1a2e;
            background: #f4f6f9;
            padding: 20px;
        }}
        .report-wrapper {{
            max-width: 1100px;
            margin: 0 auto;
            background: #fff;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.08);
            overflow: hidden;
        }}
        .report-header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
            color: #fff;
            padding: 32px 40px;
        }}
        .report-header h1 {{
            font-size: 26px;
            letter-spacing: 1px;
            margin-bottom: 6px;
        }}
        .report-header .subtitle {{
            color: #a0b4d6;
            font-size: 13px;
        }}
        .report-header .badge {{
            display: inline-block;
            background: #e94560;
            color: #fff;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 11px;
            letter-spacing: 1px;
            text-transform: uppercase;
            margin-top: 10px;
        }}
        .section {{
            padding: 28px 40px;
            border-bottom: 1px solid #eef0f5;
        }}
        .section:last-child {{ border-bottom: none; }}
        .section h2 {{
            font-size: 16px;
            font-weight: 700;
            color: #0f3460;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e94560;
            display: inline-block;
        }}
        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
            gap: 16px;
            margin-top: 12px;
        }}
        .meta-item label {{
            display: block;
            font-size: 10px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #8a93a2;
            margin-bottom: 4px;
        }}
        .meta-item span {{
            font-weight: 600;
            color: #1a1a2e;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 12px;
        }}
        th {{
            background: #f0f3fa;
            color: #0f3460;
            font-weight: 700;
            padding: 10px 12px;
            text-align: left;
            border-bottom: 2px solid #dee2ea;
            text-transform: uppercase;
            font-size: 10px;
            letter-spacing: 0.5px;
        }}
        td {{
            padding: 9px 12px;
            border-bottom: 1px solid #f0f2f7;
            vertical-align: top;
        }}
        tr:hover td {{ background: #f9faff; }}
        code {{ font-family: 'Courier New', monospace; color: #c0392b; }}
        .report-footer {{
            background: #f0f3fa;
            padding: 18px 40px;
            font-size: 11px;
            color: #8a93a2;
            text-align: center;
        }}
        .stat-boxes {{
            display: flex;
            gap: 16px;
            flex-wrap: wrap;
            margin-top: 12px;
        }}
        .stat-box {{
            background: #f0f3fa;
            border-left: 4px solid #0f3460;
            padding: 12px 18px;
            border-radius: 4px;
            min-width: 120px;
        }}
        .stat-box .stat-val {{
            font-size: 24px;
            font-weight: 700;
            color: #0f3460;
        }}
        .stat-box .stat-lbl {{
            font-size: 10px;
            color: #8a93a2;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        @media print {{
            body {{ background: #fff; padding: 0; }}
            .report-wrapper {{ box-shadow: none; border-radius: 0; }}
        }}
    </style>
</head>
<body>
<div class="report-wrapper">

    <!-- HEADER -->
    <div class="report-header">
        <h1>&#128274; ForenSync Forensic Case Report</h1>
        <div class="subtitle">Digital Forensics Investigation Platform</div>
        <div class="badge">Official Report</div>
    </div>

    <!-- CASE DETAILS -->
    <div class="section">
        <h2>Case Information</h2>
        <div class="meta-grid">
            <div class="meta-item">
                <label>Case Number</label>
                <span>{case_number}</span>
            </div>
            <div class="meta-item">
                <label>Case Title</label>
                <span>{case_title}</span>
            </div>
            <div class="meta-item">
                <label>Status</label>
                <span>{case_status}</span>
            </div>
            <div class="meta-item">
                <label>Priority</label>
                <span>{case_priority}</span>
            </div>
            <div class="meta-item">
                <label>Case Type</label>
                <span>{case_type}</span>
            </div>
            <div class="meta-item">
                <label>Created At</label>
                <span>{case_created_at}</span>
            </div>
            <div class="meta-item">
                <label>Description</label>
                <span>{case_description}</span>
            </div>
            <div class="meta-item">
                <label>Report Generated</label>
                <span>{generated_at}</span>
            </div>
        </div>
    </div>

    <!-- STATISTICS -->
    <div class="section">
        <h2>Summary Statistics</h2>
        <div class="stat-boxes">
            <div class="stat-box">
                <div class="stat-val">{evidence_count}</div>
                <div class="stat-lbl">Evidence Items</div>
            </div>
            <div class="stat-box">
                <div class="stat-val">{analyzed_count}</div>
                <div class="stat-lbl">Analyzed</div>
            </div>
            <div class="stat-box">
                <div class="stat-val">{audit_count}</div>
                <div class="stat-lbl">Audit Events</div>
            </div>
        </div>
    </div>

    <!-- EVIDENCE TABLE -->
    <div class="section">
        <h2>Evidence Chain of Custody</h2>
        <table>
            <thead>
                <tr>
                    <th>Filename</th>
                    <th>Size</th>
                    <th>MD5 Hash</th>
                    <th>SHA-256 Hash</th>
                    <th>Uploaded At</th>
                    <th>Analysis</th>
                </tr>
            </thead>
            <tbody>
                {evidence_rows}
            </tbody>
        </table>
    </div>

    <!-- ANALYSIS FINDINGS & CARVED FILES -->
    <div class="section">
        <h2>Recovered Files &amp; Analysis Findings</h2>
        {findings_html}
    </div>

    <!-- AUDIT LOG TABLE -->
    <div class="section">
        <h2>Audit Trail (Last 50 Events)</h2>
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Action</th>
                    <th>Resource Type</th>
                    <th>Resource ID</th>
                </tr>
            </thead>
            <tbody>
                {audit_rows}
            </tbody>
        </table>
    </div>

    <!-- FOOTER -->
    <div class="report-footer">
        Generated by <strong>ForenSync</strong> Digital Forensics Platform &nbsp;|&nbsp;
        Report Date: {generated_at} &nbsp;|&nbsp;
        Case: {case_number} &nbsp;|&nbsp;
        <em>This report is generated for authorized forensic investigation purposes only.</em>
    </div>

</div>
</body>
</html>'''.format(
        case_number=esc(case_data.get('case_number', 'N/A')),
        case_title=esc(case_data.get('title', 'N/A')),
        case_status=esc(str(case_data.get('status', 'N/A')).upper()),
        case_priority=esc(str(case_data.get('priority', 'N/A')).upper()),
        case_type=esc(case_data.get('case_type', 'N/A') or 'N/A'),
        case_created_at=esc(_format_ist(case_data.get('created_at'))),
        case_description=esc(case_data.get('description', '') or 'No description provided.'),
        generated_at=esc(generated_at),
        evidence_count=len(evidence_dicts),
        analyzed_count=sum(
            1 for e in evidence_dicts if e.get('analysis_status') == 'completed'
        ),
        audit_count=len(log_dicts),
        evidence_rows=evidence_rows if evidence_rows else '<tr><td colspan="6" style="text-align:center;color:#aaa;">No evidence uploaded yet.</td></tr>',
        findings_html=findings_html,
        audit_rows=audit_rows if audit_rows else '<tr><td colspan="4" style="text-align:center;color:#aaa;">No audit events recorded.</td></tr>'
    )

    report_filename = 'forensync_report_{0}_{1}.html'.format(
        case_data.get('case_number', 'unknown').replace('-', '_'),
        datetime.now(IST_TZ).strftime('%Y%m%d_%H%M%S')
    )
    report_path = os.path.join(output_dir, report_filename)
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(html_content)

    return report_path


# =============================================================================
# PDF REPORT GENERATOR
# =============================================================================

def generate_pdf_report(case, evidence_list, audit_logs, output_dir):
    """
    Generate a PDF forensic case report using reportlab.

    Falls back gracefully if reportlab is not installed — returns None
    with an explanatory message.

    Returns:
        (str, None): Path to PDF file, or (None, error_message) if failed.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        )
    except ImportError:
        return None, (
            'reportlab is not installed. '
            'Run: pip install reportlab   then retry.'
        )

    os.makedirs(output_dir, exist_ok=True)

    # Normalize data
    if hasattr(case, 'to_dict'):
        case_data = case.to_dict()
    else:
        case_data = case

    evidence_dicts = [
        e.to_dict() if hasattr(e, 'to_dict') else e for e in evidence_list
    ]
    log_dicts = [
        log.to_dict() if hasattr(log, 'to_dict') else log for log in audit_logs
    ]

    report_filename = 'forensync_report_{0}_{1}.pdf'.format(
        case_data.get('case_number', 'unknown').replace('-', '_'),
        datetime.now(IST_TZ).strftime('%Y%m%d_%H%M%S')
    )
    report_path = os.path.join(output_dir, report_filename)

    doc = SimpleDocTemplate(
        report_path,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm
    )

    styles = getSampleStyleSheet()
    dark_blue = colors.HexColor('#0f3460')
    red_accent = colors.HexColor('#e94560')
    light_bg = colors.HexColor('#f0f3fa')

    title_style = ParagraphStyle(
        'Title', parent=styles['Title'],
        fontSize=20, textColor=dark_blue,
        spaceAfter=6
    )
    heading_style = ParagraphStyle(
        'Heading', parent=styles['Heading2'],
        fontSize=13, textColor=dark_blue,
        spaceBefore=14, spaceAfter=6
    )
    normal_style = styles['Normal']
    small_style = ParagraphStyle(
        'Small', parent=styles['Normal'],
        fontSize=8, textColor=colors.grey
    )

    story = []

    # Title
    story.append(Paragraph('ForenSync Forensic Case Report', title_style))
    story.append(Paragraph(
        'Case: {0} | Generated: {1}'.format(
            case_data.get('case_number', 'N/A'),
            _format_ist(datetime.now(IST_TZ))
        ),
        small_style
    ))
    story.append(HRFlowable(width='100%', thickness=2, color=red_accent))
    story.append(Spacer(1, 0.4 * cm))

    # Case details table
    story.append(Paragraph('Case Information', heading_style))
    case_table_data = [
        ['Field', 'Value'],
        ['Case Number', case_data.get('case_number', 'N/A')],
        ['Title', case_data.get('title', 'N/A')],
        ['Status', str(case_data.get('status', 'N/A')).upper()],
        ['Priority', str(case_data.get('priority', 'N/A')).upper()],
        ['Case Type', str(case_data.get('case_type', 'N/A') or 'N/A')],
        ['Created At', _format_ist(case_data.get('created_at'))],
        ['Description', str(case_data.get('description', '') or 'N/A')],
    ]
    case_table = Table(case_table_data, colWidths=[5 * cm, 12 * cm])
    case_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), dark_blue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTSIZE', (0, 0), (-1, 0), 9),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BACKGROUND', (0, 1), (0, -1), light_bg),
        ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 1), (-1, -1), 8),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, light_bg]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2ea')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(case_table)
    story.append(Spacer(1, 0.5 * cm))

    # Evidence table
    story.append(Paragraph(
        'Evidence Chain of Custody ({0} items)'.format(len(evidence_dicts)),
        heading_style
    ))
    ev_header = ['Filename', 'Size', 'MD5 Hash', 'Uploaded At', 'Status']
    ev_rows = [ev_header]
    for ev in evidence_dicts:
        ev_rows.append([
            str(ev.get('original_filename', 'N/A'))[:40],
            str(ev.get('file_size_human', 'N/A')),
            str(ev.get('md5_hash', 'N/A'))[:20] + '...' if ev.get('md5_hash') else 'N/A',
            _format_ist(ev.get('uploaded_at')),
            str(ev.get('analysis_status', 'pending')).upper()
        ])
    if len(ev_rows) == 1:
        ev_rows.append(['No evidence uploaded yet', '', '', '', ''])

    ev_table = Table(ev_rows, colWidths=[4.5 * cm, 2 * cm, 3.5 * cm, 5 * cm, 2 * cm])
    ev_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), dark_blue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 7),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, light_bg]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2ea')),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(ev_table)
    story.append(Spacer(1, 0.5 * cm))

    # Recovered files & analysis findings
    findings = _extract_analysis_findings(evidence_dicts)
    story.append(Paragraph('Recovered Files & Analysis Findings', heading_style))
    if not findings:
        story.append(Paragraph('No analysis or carving findings recorded yet.', normal_style))
    else:
        for item in findings:
            summary_str = ', '.join('{0}: {1}'.format(k, v) for k, v in (item.get('summary') or {}).items()) or 'Completed'
            story.append(Paragraph(
                '<b>{0}</b> ({1}) - {2}'.format(item['filename'], item['plugin'], summary_str),
                normal_style
            ))
            story.append(Spacer(1, 0.2 * cm))
            carved = item.get('carved_files') or []
            if carved:
                c_rows = [['Carved Filename', 'Type', 'Offset', 'Size']]
                for cf in carved[:40]:
                    off = cf.get('offset_start')
                    off_hex = '0x{0:X}'.format(off) if isinstance(off, int) else 'N/A'
                    c_rows.append([
                        str(cf.get('output_filename', 'N/A'))[:42],
                        str(cf.get('type', 'N/A')),
                        off_hex,
                        str(cf.get('size_human', 'N/A'))
                    ])
                c_table = Table(c_rows, colWidths=[7.5 * cm, 2.5 * cm, 3.5 * cm, 3.5 * cm])
                c_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), dark_blue),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 7),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, light_bg]),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2ea')),
                    ('PADDING', (0, 0), (-1, -1), 4),
                ]))
                story.append(c_table)
                story.append(Spacer(1, 0.3 * cm))
    story.append(Spacer(1, 0.4 * cm))

    # Audit log table (last 30)
    story.append(Paragraph(
        'Audit Trail (Last 30 events of {0} total)'.format(len(log_dicts)),
        heading_style
    ))
    audit_header = ['Timestamp', 'Action', 'Resource Type', 'Resource ID']
    audit_rows_data = [audit_header]
    for log in log_dicts[-30:]:
        audit_rows_data.append([
            _format_ist(log.get('timestamp')) if log.get('timestamp') else '',
            str(log.get('action', '')),
            str(log.get('resource_type', '') or ''),
            str(log.get('resource_id', '') or '')[:20]
        ])
    if len(audit_rows_data) == 1:
        audit_rows_data.append(['No audit events yet', '', '', ''])

    audit_table = Table(
        audit_rows_data, colWidths=[5 * cm, 3.5 * cm, 3.5 * cm, 5 * cm]
    )
    audit_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), dark_blue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 7),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, light_bg]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2ea')),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(audit_table)
    story.append(Spacer(1, 0.8 * cm))

    # Footer note
    story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#dee2ea')))
    story.append(Spacer(1, 0.2 * cm))
    story.append(Paragraph(
        'Generated by ForenSync Digital Forensics Platform. '
        'This report is for authorized investigative use only.',
        small_style
    ))

    doc.build(story)
    return report_path, None


# =============================================================================
# JSON REPORT EXPORT
# =============================================================================

def generate_json_report(case, evidence_list, audit_logs, output_dir):
    """
    Export all case data to a structured JSON file.

    Returns:
        str: Absolute path to the generated JSON file.
    """
    os.makedirs(output_dir, exist_ok=True)

    case_data = dict(case.to_dict() if hasattr(case, 'to_dict') else case)
    for k in ('created_at', 'updated_at', 'closed_at'):
        if case_data.get(k):
            case_data[k] = _format_ist(case_data[k])

    raw_evidence = [
        dict(e.to_dict() if hasattr(e, 'to_dict') else e) for e in evidence_list
    ]
    evidence_dicts = []
    for ev in raw_evidence:
        if ev.get('uploaded_at'):
            ev['uploaded_at'] = _format_ist(ev['uploaded_at'])
        evidence_dicts.append(ev)

    log_dicts = []
    for log in audit_logs:
        ld = dict(log.to_dict() if hasattr(log, 'to_dict') else log)
        if ld.get('timestamp'):
            ld['timestamp'] = _format_ist(ld['timestamp'])
        log_dicts.append(ld)

    report = {
        'generated_at': _format_ist(datetime.now(IST_TZ)),
        'timezone': 'IST (Asia/Kolkata)',
        'tool': 'ForenSync v1.0.0',
        'report_type': 'case_export',
        'case': case_data,
        'evidence': evidence_dicts,
        'analysis_findings': _extract_analysis_findings(evidence_dicts),
        'audit_log': log_dicts,
        'statistics': {
            'evidence_count': len(evidence_dicts),
            'analyzed_count': sum(
                1 for e in evidence_dicts if e.get('analysis_status') == 'completed'
            ),
            'audit_event_count': len(log_dicts)
        }
    }

    report_filename = 'forensync_report_{0}_{1}.json'.format(
        case_data.get('case_number', 'unknown').replace('-', '_'),
        datetime.now(IST_TZ).strftime('%Y%m%d_%H%M%S')
    )
    report_path = os.path.join(output_dir, report_filename)
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, default=str)

    return report_path
