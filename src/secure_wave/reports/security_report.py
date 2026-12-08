"""Readable security report with technical appendix and atomic export."""
from __future__ import annotations
import copy
import csv
import json
import os
import tempfile
from pathlib import Path
from secure_wave.paths import PROJECT_ROOT
from xml.sax.saxutils import escape
from secure_wave.application.presentation import overview, local_time, field_label, rule_name, value_text

BLOCKED = {"api_key", "authorization", "experimental_bearer_token", "custom_headers", "http_headers", "credential_blob"}


def safe_bundle(bundle):
    def clean(value):
        if isinstance(value, dict):
            return {k:clean(v) for k,v in value.items() if k.lower() not in BLOCKED}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    return clean({k:bundle[k] for k in ("snapshot", "result", "ai_analyses") if k in bundle})


def csv_safe(value):
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else text


def report_sections(bundle):
    o = overview(bundle)
    result = bundle["result"]
    sections = [("Executive Summary", [
        "Network: " + o["network"], "Overall result: " + o["result"], "Scope: " + o["mode"],
        "Assessment Completeness: " + o["completeness"], "Assessment time: " + local_time(result["assessed_at"]),
        o["partial_warning"], "This report evaluates configuration evidence, not attack activity or absolute safety."])]
    strengths = [x["title"] + ": " + x["text"] for x in o["strengths"]]
    sections.append(("Security Strengths", strengths or ["No positive requirement checks could be established from the available evidence."]))
    risks = []
    for x in o["risks"]:
        risks += [x["severity"].title() + " Risk - " + x["title"], "What was detected? " + x["detected"],
                  "Why does it matter? " + x["why"], "What should you do? " + x["action"], x["basis"]]
    sections.append(("Security Issues", risks or ["No adverse findings in the evaluated data. This does not establish that all configuration settings are secure."]))
    improvements = [x["title"] + ": " + x["text"] + " " + x["action"] for x in o["improvements"]]
    improvements += [x["title"] + ": " + x["text"] + " " + x["action"] for x in o["observations"]]
    sections.append(("Recommended Improvements", improvements or ["No additional hardening recommendation was established."]))
    sections.append(("Recommended Actions", [f"{i}. {x}" for i,x in enumerate(o["actions"],1)] or ["Maintain supported firmware and verify settings outside the assessment scope."]))
    ai = ["Status: " + o["ai_status"]] + o["ai_text"]
    if not o["ai_text"]:
        ai.append("AI was skipped or unavailable. The deterministic Security Rules results remain available independently.")
    sections.append(("AI Analysis (advisory)", ai))
    limitations = list(o["limitations"])
    if o["missing"]:
        limitations += ["Missing information: " + "; ".join(o["missing"])]
    if o["conflicts"]:
        limitations += ["Conflicting evidence: " + "; ".join(o["conflicts"])]
    limitations += ["Not applicable and out-of-scope checks are not counted as passed.",
                    "All severity assignments and the minimum 12-character declared passphrase policy are project policy, not a universal WPA/NIST scoring standard."]
    sections.append(("Assessment Limitations", limitations))
    return sections


def technical_sections(bundle):
    s,r=bundle["snapshot"],bundle["result"]
    sections=[("Technical Appendix", [
        "Assessment ID: "+r["assessment_id"], "UTC timestamp: "+r["assessed_at"],
        "Target BSSID: "+str(s["target"]["bssid"] or "Not supplied"),
        "Policy versions: criteria="+r["criteria_version"]+"; risk="+r["risk_policy_version"]+"; schema="+r["schema_version"],
        "Scope: configuration="+str(s["scope"]["configuration"])+", administration="+str(s["scope"]["administration"])+", usage="+s["scope"]["usage_context"],
        "Counts: "+", ".join(k+"="+str(v) for k,v in r["counts"].items())])]
    rule_lines=[]
    for rule in r["rules"]:
        rule_lines += [rule["rule_id"]+" | "+rule_name(rule)+" | "+rule["finding_type"]+" | "+rule["status"]+" | "+str(rule["severity"] or "No risk severity"),
                       rule["description"], "Recommendation: "+rule["recommendation"],
                       "Evidence: "+(", ".join(rule["evidence_ids"]) or "None established"),
                       "References: "+", ".join(rule["reference_ids"])]
    sections.append(("Rule-based findings (deterministic)",rule_lines))
    evidence=[]
    for e in s["evidence"]:
        evidence += [e["evidence_id"]+" - "+field_label(e["field_name"])+": "+value_text(e["normalized_value"]),
                     "Source: "+e["source_tool"]+" / "+e["source_type"]+" / "+e["information_basis"]+" / "+e["verification_status"]+"; observed "+e["observed_at"],
                     "Availability: "+e["availability_status"]+"; source note: "+(e["notes"] or "Not provided")]
    sections.append(("Evidence and Data Sources", evidence or ["No evidence records were supplied."]))
    for record in bundle.get("ai_analyses",[]):
        lines=[key.replace("_"," ").title()+": "+value_text(record.get(key)) for key in ("status","provider","model","protocol","prompt_version","payload_hash","created_at","duration_seconds","http_status") if key in record]
        usage=record.get("usage",{})
        if isinstance(usage,dict):
            lines += ["Provider usage: "+", ".join(k+"="+str(v) for k,v in usage.items() if isinstance(v,(int,float)))]
        sections.append(("AI Request Metadata",lines))
    catalog=PROJECT_ROOT/"docs/research/reference_catalog.json"
    sources=json.loads(catalog.read_text(encoding="utf-8"))
    ids={ref for rule in r["rules"] for ref in rule["reference_ids"]}
    sections.append(("Security References", [item["id"]+": "+item["title"]+"; "+str(item.get("version") or "")+"; "+(item.get("url") or item.get("doi_or_url") or "Local course reference; see project bibliography") for item in sources if item["id"] in ids]))
    return sections


def report_text(bundle):
    bundle=safe_bundle(bundle)
    lines=["Secure Wave Analyzer - AI Edition V2", "Wi-Fi Security Configuration Assessment", ""]
    for heading,paragraphs in report_sections(bundle)+technical_sections(bundle):
        lines += [heading,*paragraphs,""]
    return "\n".join(lines)


def _pdf(bundle,path):
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, KeepTogether
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
    except ImportError:
        raise RuntimeError("ReportLab is unavailable. CSV and JSON remain available.") from None
    styles=getSampleStyleSheet()
    font_dir=Path(os.environ.get("SystemRoot","C:/Windows"))/"Fonts"
    regular,bold="Helvetica","Helvetica-Bold"
    if (font_dir/"arial.ttf").exists():
        for name,file in (("SecureWaveUnicode","arial.ttf"),("SecureWaveBold","arialbd.ttf")):
            if name not in pdfmetrics.getRegisteredFontNames() and (font_dir/file).exists():
                pdfmetrics.registerFont(TTFont(name,str(font_dir/file)))
        regular="SecureWaveUnicode"
        bold="SecureWaveBold" if "SecureWaveBold" in pdfmetrics.getRegisteredFontNames() else regular
    styles.add(ParagraphStyle(name="WaveTitle",fontName=bold,fontSize=22,leading=27,textColor=colors.HexColor("#182E49"),spaceAfter=14))
    styles.add(ParagraphStyle(name="WaveHeading",fontName=bold,fontSize=13,leading=18,textColor=colors.HexColor("#182E49"),spaceBefore=15,spaceAfter=8,keepWithNext=True))
    styles.add(ParagraphStyle(name="WaveBody",fontName=regular,fontSize=10,leading=14,spaceAfter=7,wordWrap="CJK"))
    styles.add(ParagraphStyle(name="WaveSmall",fontName=regular,fontSize=8.5,leading=12,spaceAfter=5,wordWrap="CJK"))
    def p(text,style="WaveBody"):
        return Paragraph(escape(str(text)),styles[style])
    story=[p("Wi-Fi Security Report","WaveTitle"),p("Secure Wave Analyzer - AI Edition V2"),Spacer(1,8)]
    o=overview(bundle)
    summary=Table([[p(k),p(v)] for k,v in [("Network",o["network"]),("Overall Result",o["result"]),("Assessment Mode",o["mode"]),("Completeness",o["completeness"])]],colWidths=[130,365],hAlign="LEFT")
    summary.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),colors.HexColor("#EAF0F7")),("VALIGN",(0,0),(-1,-1),"TOP"),("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#CBD5E1")),("INNERGRID",(0,0),(-1,-1),0.3,colors.HexColor("#DCE3EC")),("LEFTPADDING",(0,0),(-1,-1),9),("RIGHTPADDING",(0,0),(-1,-1),9),("TOPPADDING",(0,0),(-1,-1),7),("BOTTOMPADDING",(0,0),(-1,-1),4)]))
    story.append(summary)
    for heading,lines in report_sections(bundle):
        story.append(p(heading,"WaveHeading"))
        story.extend(p(line) for line in lines)
    story.append(PageBreak())
    for heading,lines in technical_sections(bundle):
        if heading=="Security References":story.append(PageBreak())
        story.append(p(heading,"WaveHeading"))
        if heading=="Rule-based findings (deterministic)":
            for start in range(0,len(lines),5):story.append(KeepTogether([p(line,"WaveSmall") for line in lines[start:start+5]]))
        else:story.extend(p(line,"WaveSmall") for line in lines)
    def footer(canvas,doc):
        canvas.saveState();canvas.setStrokeColor(colors.HexColor("#CBD5E1"));canvas.line(42,35,A4[0]-42,35)
        canvas.setFont(regular,8);canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(42,23,"Configuration evidence only - AI explanation is advisory")
        canvas.drawRightString(A4[0]-42,23,f"Page {doc.page}");canvas.restoreState()
    SimpleDocTemplate(path,pagesize=A4,rightMargin=48,leftMargin=48,topMargin=40,bottomMargin=48,title="Wi-Fi Security Configuration Assessment").build(story,onFirstPage=footer,onLaterPages=footer)


def export_report(bundle,path):
    bundle=safe_bundle(bundle)
    destination=Path(path);fmt=destination.suffix.lower()
    if fmt not in {".json",".csv",".pdf"}:
        raise ValueError("Choose PDF, CSV or JSON.")
    destination.parent.mkdir(parents=True,exist_ok=True)
    handle,temporary=tempfile.mkstemp(prefix=".secure-wave-",suffix=fmt,dir=destination.parent);os.close(handle)
    try:
        if fmt==".json":
            Path(temporary).write_text(json.dumps(bundle,ensure_ascii=False,indent=2),encoding="utf-8")
        elif fmt==".pdf":
            _pdf(bundle,temporary)
        else:
            with open(temporary,"w",encoding="utf-8-sig",newline="") as file:
                writer=csv.writer(file)
                writer.writerow(["section","id","setting/status","value/severity","details","source/references"])
                s,r=bundle["snapshot"],bundle["result"]
                rows=[["assessment",r["assessment_id"],r["assessment_status"],r["configuration_risk"],r["completeness"],r["assessed_at"]],
                      ["target","",s["target"]["bssid"],s["target"]["ssid_display"],s["assessment_mode"],""]]
                rows += [["rule",rule["rule_id"],rule["status"],rule["severity"],rule["description"]+" "+rule["recommendation"],";".join(rule["evidence_ids"]+rule["reference_ids"])] for rule in r["rules"]]
                rows += [["evidence",e["evidence_id"],e["field_name"],value_text(e["normalized_value"]),e["information_basis"]+"/"+e["verification_status"],e["source_tool"]+" / "+e["observed_at"]] for e in s["evidence"]]
                rows += [["limitation","","","",x,""] for x in r["limitations"]]
                for analysis in bundle.get("ai_analyses",[]):
                    rows.append(["AI advisory","","","",json.dumps(analysis,ensure_ascii=False),""])
                for row in rows:writer.writerow(map(csv_safe,row))
        os.replace(temporary,destination)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)
