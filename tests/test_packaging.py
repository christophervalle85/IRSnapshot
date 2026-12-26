"""Source packages contain the published docs and nothing nested below them."""
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_docs_are_not_included_recursively():
    rules = [line.split() for line in (PROJECT_ROOT / 'MANIFEST.in').read_text(encoding='utf-8').splitlines()]
    docs_rules = [rule for rule in rules if any(part.startswith('docs') for part in rule[1:])]
    assert docs_rules == [['include', 'docs/*.md', 'docs/*.json']]


def test_source_package_leaves_out_nested_docs(tmp_path):
    pytest.importorskip('setuptools', reason='building a source package requires setuptools')
    project = tmp_path / 'project'
    (project / 'irsnapshot').mkdir(parents=True)
    (project / 'docs' / 'local').mkdir(parents=True)
    for name in ('pyproject.toml', 'MANIFEST.in', 'README.md', 'irsnapshot/__init__.py'):
        shutil.copyfile(PROJECT_ROOT / name, project / name)
    for name in ('guide.md', 'data.json', 'local/notes.md', 'local/notes.json'):
        (project / 'docs' / name).write_text('{}', encoding='utf-8')

    subprocess.run(
        [sys.executable, '-c', "import setuptools.build_meta as b; b.build_sdist('out')"],
        cwd=project, capture_output=True, check=True, timeout=60,
    )

    archive, = (project / 'out').glob('*.tar.gz')
    with tarfile.open(archive) as package:
        names = {member.name.partition('/')[2] for member in package if member.isfile()}
    assert {name for name in names if name.startswith('docs/')} == {'docs/guide.md', 'docs/data.json'}
