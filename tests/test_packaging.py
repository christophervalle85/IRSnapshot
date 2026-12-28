"""Source packages contain the published docs and nothing nested below them."""
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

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
    shutil.copytree(PROJECT_ROOT / 'samples', project / 'samples')

    subprocess.run(
        [sys.executable, '-c', "import setuptools.build_meta as b; b.build_sdist('out')"],
        cwd=project, capture_output=True, check=True, timeout=60,
    )

    archive, = (project / 'out').glob('*.tar.gz')
    with tarfile.open(archive) as package:
        names = {member.name.partition('/')[2] for member in package if member.isfile()}
    assert {name for name in names if name.startswith('docs/')} == {'docs/guide.md', 'docs/data.json'}
    assert {name for name in names if name.startswith('samples/')} == {
        f'samples/{path.name}' for path in (PROJECT_ROOT / 'samples').iterdir() if not path.name.startswith('.')}


def test_versions_match():
    from irsnapshot import __version__
    project = tomllib.loads((PROJECT_ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
    assert project['version'] == __version__


def test_license_is_declared_and_packaged(tmp_path):
    pytest.importorskip('setuptools', reason='building package metadata requires setuptools')
    (tmp_path / 'irsnapshot').mkdir()
    (tmp_path / 'out').mkdir()
    for name in ('pyproject.toml', 'README.md', 'LICENSE', 'irsnapshot/__init__.py'):
        shutil.copyfile(PROJECT_ROOT / name, tmp_path / name)

    subprocess.run(
        [sys.executable, '-c', "import setuptools.build_meta as b; b.prepare_metadata_for_build_wheel('out')"],
        cwd=tmp_path, capture_output=True, check=True, timeout=60,
    )

    metadata, = (tmp_path / 'out').glob('*.dist-info/METADATA')
    lines = metadata.read_text(encoding='utf-8').splitlines()
    assert 'License-Expression: MIT' in lines
    assert 'License-File: LICENSE' in lines
    assert (metadata.parent / 'licenses' / 'LICENSE').read_bytes() == (PROJECT_ROOT / 'LICENSE').read_bytes()
