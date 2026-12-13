from guardianx_app.modules.files import digest, walk

def test_sha256_and_walk(tmp_path):
    f=tmp_path/'evidence.txt';f.write_text('harmless sample')
    assert digest(f)=='a0e537a1f73fb7a3b5eddfa1bc6b6143cbbd6dac4509ccceef3c5bb9084796d2'
    rows=walk(tmp_path)
    assert len(rows)==1 and rows[0][0]==str(f)
