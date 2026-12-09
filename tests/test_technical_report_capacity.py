from io import BytesIO
from pypdf import PdfReader
from scripts.qualify_phase20 import fixture
from reconai.core import database
from reconai.reports.snapshot import capture, Options
from reconai.reports.pdf import Report, render, MAX_PAGES


def test_fifty_asset_technical_report_fits_without_lowering_record_limits(tmp_path):
    db=tmp_path/'report.sqlite3';database.init_db(db)
    sid=database.save_scan(fixture(50,1),db_path=db)
    bundle=capture(sid,Options(report_type='technical'),db_path=db)
    data=render(bundle);reader=PdfReader(BytesIO(data))
    assert MAX_PAGES==120 and len(reader.pages)<=MAX_PAGES
    text='\n'.join(page.extract_text() for page in reader.pages)
    for finding in bundle['assessment']['findings'][:40]:
        assert finding['finding_id'] in text
    for host in range(50):
        assert f'h{host}.capacity.example.test' in text
    assert 'Omitted from this section' in text
    executive=Report(capture(sid,Options(report_type='executive'),db_path=db))
    assert executive.style['body'].fontSize==9
    assert executive.style['body'].leading==13 and executive.style['body'].spaceAfter==5
    technical=Report(bundle)
    assert technical.style['body'].fontSize==9
