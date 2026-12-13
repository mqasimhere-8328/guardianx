from guardianx_app.reports.pdf import create

def test_pdf_report_generated(tmp_path):
    target=tmp_path/'report.pdf'
    create(target,{'scan_type':'Quick','score':80,'categories':[],'alerts':[]})
    assert target.exists() and target.stat().st_size>500
