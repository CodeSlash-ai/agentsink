"""YAML loading that keeps line numbers and does not turn the `on:` key into True."""

from __future__ import annotations

from pathlib import Path

import yaml


class LStr(str):
    """A string that remembers the line it started on."""

    line: int = 0
    block: bool = False

    def line_of(self, offset: int) -> int:
        """Line number of the `offset`-th line of this string in the file."""
        return self.line + offset + (1 if self.block else 0)


class LDict(dict):
    line: int = 0

    def __init__(self) -> None:
        super().__init__()
        self.key_lines: dict[str, int] = {}


class LList(list):
    line: int = 0


def _scalar(node: yaml.ScalarNode):
    tag = node.tag.rsplit(":", 1)[-1]
    if node.style is None:
        if tag == "null":
            return None
        if tag == "bool":
            return node.value.lower() in ("true", "yes", "on", "y")
    s = LStr(node.value)
    s.line = node.start_mark.line + 1
    s.block = node.style in ("|", ">")
    return s


def _build(node):
    if isinstance(node, yaml.MappingNode):
        d = LDict()
        d.line = node.start_mark.line + 1
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == "<<":
                merged = _build(v)
                for m in merged if isinstance(merged, list) else [merged]:
                    if isinstance(m, dict):
                        for mk, mv in m.items():
                            d.setdefault(mk, mv)
                continue
            key = k.value if isinstance(k, yaml.ScalarNode) else str(_build(k))
            d[key] = _build(v)
            d.key_lines[key] = k.start_mark.line + 1
        return d
    if isinstance(node, yaml.SequenceNode):
        lst = LList(_build(n) for n in node.value)
        lst.line = node.start_mark.line + 1
        return lst
    return _scalar(node)


def load(path: Path):
    """Parse a YAML file. Returns None when the file is empty or not valid YAML."""
    try:
        node = yaml.compose(path.read_text(encoding="utf-8", errors="replace"), Loader=yaml.SafeLoader)
    except (yaml.YAMLError, OSError, RecursionError):
        return None
    return _build(node) if node is not None else None


def text(value) -> str:
    """Scalar as text; booleans and None come back the way a workflow author wrote them."""
    if value is None:
        return ""
    if value is True:
        return "true"
    if value is False:
        return "false"
    return value if isinstance(value, str) else ""


def line(value, default: int = 0) -> int:
    return getattr(value, "line", default) or default
