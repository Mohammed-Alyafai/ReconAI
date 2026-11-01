"""Review distribution identity, provenance and portable navigation."""
import hashlib
import json
from pathlib import Path
import zipfile
import pytest
from scripts.build_review_phase21 import build_review


def test_review_package_is_reproducible_scoped_and_explicit(tmp_path):
    source=tmp_path/'source'
    source.mkdir()
    (source/'README.md').write_text('existing source documentation')
    (source/'.env').write_text('SECRET=never-package')
    docs=tmp_path/'handoff'
    docs.mkdir()
    (docs/'Phase 21 - Review.md').write_text('# Review\n<unsafe>')
    first,second=tmp_path/'a.zip',tmp_path/'b.zip'
    a=build_review(first,docs,source)
    b=build_review(second,docs,source)
    assert a['sha256']==b['sha256']
    with zipfile.ZipFile(first) as archive:
        assert not any(name.endswith('/.env') for name in archive.namelist())
        manifest=json.loads(archive.read('ReconAI-review/REVIEW_MANIFEST.json'))
        assert manifest['status']['production_approved'] is False
        for name,digest in manifest['sha256'].items():
            assert hashlib.sha256(archive.read('ReconAI-review/'+name)).hexdigest()==digest
        assert b'&lt;unsafe&gt;' in archive.read('ReconAI-review/review-docs/Phase 21 - Review.html')
        assert b'review-docs/Phase 21 - Review.html' in archive.read('ReconAI-review/REVIEW_GUIDE.html')
    with pytest.raises(FileExistsError):
        build_review(first,docs,source)


def test_review_builder_is_distributable():
    from scripts.build_release import files
    root=Path(__file__).resolve().parents[1]
    selected={p.relative_to(root).as_posix() for p in files(root)}
    assert {'OVERVIEW.md','PRODUCT_READINESS_PLAN.md','scripts/build_review_phase21.py'} <= selected
