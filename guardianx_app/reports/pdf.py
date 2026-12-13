from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from datetime import datetime

def create(path, result):
    doc=SimpleDocTemplate(str(path),pagesize=letter,rightMargin=0.65*inch,leftMargin=0.65*inch)
    s=getSampleStyleSheet(); story=[Paragraph('GuardianX Security Assessment',s['Title']),Paragraph(f"Generated {datetime.now().astimezone().isoformat(timespec='seconds')}",s['Normal']),Spacer(1,12)]
    story += [Paragraph(f"Scan type: {result.get('scan_type','—')} | Score: {result.get('score','Unable to verify')} / 100",s['Heading2'])]
    coverage=result.get('coverage',{});story.append(Paragraph(f"Verified security checks: {coverage.get('verified','unknown')} of {coverage.get('total','unknown')}",s['Normal']));story.append(Spacer(1,8))
    cats=[['Category','Score','Evidence']]+[[c['category'],str(c['score']),c['detail']] for c in result.get('categories',[])]
    t=Table(cats,colWidths=[1.5*inch,.7*inch,4.7*inch],repeatRows=1); t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#17324d')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),.3,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP'),('PADDING',(0,0),(-1,-1),6)])); story += [t,Spacer(1,14),Paragraph('Findings',s['Heading2'])]
    alerts=result.get('alerts',[])
    if not alerts: story.append(Paragraph('No findings matched the current rules during this scan. Unavailable checks may limit coverage.',s['Normal']))
    for a in alerts: story += [Paragraph(f"{a['severity']}: {a['title']}",s['Heading3']),Paragraph(a['description'],s['Normal']),Paragraph(f"Recommended action: {a['recommendation']}",s['Normal']),Spacer(1,8)]
    story += [Spacer(1,10),Paragraph('This report summarizes local rule based checks and is not a guarantee that the computer is free of malware.',s['Italic'])]
    doc.build(story)
