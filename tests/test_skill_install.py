"""The skill's automatic installer must resolve this project's distribution."""

import tomllib
from pathlib import Path

import yaml


def test_skill_installer_matches_the_published_distribution():
    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    skill = root / "skills" / "ai-guardian" / "SKILL.md"
    frontmatter = yaml.safe_load(skill.read_text().split("---", 2)[1])
    assert frontmatter["installer"] == {"kind": "uv", "package": project["name"]}
