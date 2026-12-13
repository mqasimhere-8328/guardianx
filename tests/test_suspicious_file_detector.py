from guardianx_app.modules.suspicious_file_detector import inspect

def test_script_extension_is_labeled_review_not_malware(tmp_path):
    sample=tmp_path/'review.ps1';sample.write_text('Write-Output "harmless"')
    result=inspect(sample)
    assert len(result)==1
    assert result[0]['risk']=='Review'
    assert 'not a malware verdict' in result[0]['assessment']
