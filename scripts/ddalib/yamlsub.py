"""Strict YAML-subset parser (stdlib only).

`dda` must run without third-party packages, and `config.yaml` is
human-owned, so the parser is deliberately small and fails closed: any
construct it does not understand raises `YamlSubsetError` instead of
guessing.

Supported:
  - block mappings (`key: value`, `key:` + indented block)
  - block sequences (`- scalar`, `- key: value` mapping items)
  - scalars: null/~, true/false, ints, floats, single/double quoted strings,
    plain strings
  - flow sequences of scalars on one line: `[a, "b", 3]`, and `{}` / `[]`
  - `#` comments (outside quotes)

Rejected: tabs in indentation, anchors/aliases/tags, block scalars (| >),
flow mappings with content, multi-document streams, duplicate keys.
"""
from __future__ import annotations

import re

__all__ = ["YamlSubsetError", "loads", "load_file"]


class YamlSubsetError(ValueError):
    pass


_KEY_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_\-\.]*)\s*:(?:\s+(.*))?$")
_INT_RE = re.compile(r"^[-+]?[0-9]+$")
_FLOAT_RE = re.compile(r"^[-+]?([0-9]+\.[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$")


def _strip_comment(line: str, lineno: int) -> str:
    kept_chars = []
    quote = None
    index = 0
    while index < len(line):
        ch = line[index]
        if quote:
            kept_chars.append(ch)
            if ch == "\\" and quote == '"' and index + 1 < len(line):
                kept_chars.append(line[index + 1])
                index += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            kept_chars.append(ch)
        elif ch == "#" and (index == 0 or line[index - 1] in " \t"):
            break
        else:
            kept_chars.append(ch)
        index += 1
    if quote:
        raise YamlSubsetError(f"line {lineno}: unterminated quoted string")
    return "".join(kept_chars).rstrip()


def _scalar(text: str, lineno: int):
    scalar_text = text.strip()
    if scalar_text == "" or scalar_text in ("~", "null", "Null", "NULL"):
        return None
    if scalar_text[0] in "&*!|>":
        raise YamlSubsetError(f"line {lineno}: unsupported YAML construct {scalar_text[0]!r}")
    if scalar_text in ("true", "True", "TRUE"):
        return True
    if scalar_text in ("false", "False", "FALSE"):
        return False
    if scalar_text == "[]":
        return []
    if scalar_text == "{}":
        return {}
    if scalar_text[0] == "{":
        raise YamlSubsetError(f"line {lineno}: flow mappings are not supported")
    if scalar_text[0] == "[":
        if scalar_text[-1] != "]":
            raise YamlSubsetError(f"line {lineno}: unterminated flow sequence")
        return [_scalar(p, lineno) for p in _split_flow(scalar_text[1:-1], lineno)]
    if scalar_text[0] == '"':
        if len(scalar_text) < 2 or scalar_text[-1] != '"':
            raise YamlSubsetError(f"line {lineno}: bad double-quoted string")
        quoted_body = scalar_text[1:-1]
        try:
            import json
            return json.loads('"' + quoted_body + '"')
        except ValueError as exc:
            raise YamlSubsetError(f"line {lineno}: bad escape in string: {exc}") from None
    if scalar_text[0] == "'":
        if len(scalar_text) < 2 or scalar_text[-1] != "'":
            raise YamlSubsetError(f"line {lineno}: bad single-quoted string")
        return scalar_text[1:-1].replace("''", "'")
    if _INT_RE.match(scalar_text):
        return int(scalar_text)
    if _FLOAT_RE.match(scalar_text):
        return float(scalar_text)
    if ": " in scalar_text or scalar_text.endswith(":"):
        # Never echo the scalar: a malformed goldfish.yaml can put the key there.
        raise YamlSubsetError(f"line {lineno}: ambiguous plain scalar; quote it")
    return scalar_text


def _split_flow(inner: str, lineno: int) -> list[str]:
    elements, current_chars, quote = [], [], None
    for ch in inner:
        if quote:
            current_chars.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            current_chars.append(ch)
        elif ch in "[]{}":
            raise YamlSubsetError(f"line {lineno}: nested flow collections are not supported")
        elif ch == ",":
            elements.append("".join(current_chars))
            current_chars = []
        else:
            current_chars.append(ch)
    last_element = "".join(current_chars)
    if last_element.strip() or elements:
        elements.append(last_element)
    elements = [p for p in elements]
    if any(not p.strip() for p in elements):
        raise YamlSubsetError(f"line {lineno}: empty element in flow sequence")
    return elements


def _lines(text: str):
    parsed_lines = []
    for lineno, raw_line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if raw_line.strip() in ("---", "...") and lineno == 1:
            continue
        if raw_line.strip() in ("---", "..."):
            raise YamlSubsetError(f"line {lineno}: multi-document streams are not supported")
        uncommented = _strip_comment(raw_line, lineno)
        if not uncommented.strip():
            continue
        indent_str = uncommented[: len(uncommented) - len(uncommented.lstrip(" \t"))]
        if "\t" in indent_str:
            raise YamlSubsetError(f"line {lineno}: tab in indentation")
        parsed_lines.append((lineno, len(indent_str), uncommented.strip()))
    return parsed_lines


def loads(text: str):
    lines = _lines(text)
    if not lines:
        return {}
    value, pos = _parse_block(lines, 0, lines[0][1])
    if pos != len(lines):
        lineno = lines[pos][0]
        raise YamlSubsetError(f"line {lineno}: unexpected indentation")
    return value


def _parse_block(lines, pos, indent):
    if lines[pos][2].startswith("- ") or lines[pos][2] == "-":
        return _parse_seq(lines, pos, indent)
    return _parse_map(lines, pos, indent)


def _parse_map(lines, pos, indent, first_inline=None):
    mapping: dict = {}
    while pos < len(lines):
        lineno, line_indent, line_text = lines[pos]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YamlSubsetError(f"line {lineno}: unexpected indentation")
        if line_text.startswith("- ") or line_text == "-":
            raise YamlSubsetError(f"line {lineno}: sequence item where a mapping key was expected")
        key_match = _KEY_RE.match(line_text)
        if not key_match:
            # Line numbers only: the body may carry a credential value.
            raise YamlSubsetError(f"line {lineno}: expected 'key: value'")
        key, value_text = key_match.group(1), key_match.group(2)
        if key in mapping:
            raise YamlSubsetError(f"line {lineno}: duplicate key {key!r}")
        pos += 1
        if value_text is None or value_text == "":
            if pos < len(lines) and lines[pos][1] > indent:
                mapping[key], pos = _parse_block(lines, pos, lines[pos][1])
            elif pos < len(lines) and lines[pos][1] == indent and (
                lines[pos][2].startswith("- ") or lines[pos][2] == "-"
            ):
                # YAML allows a sequence at the same indent as its parent key.
                mapping[key], pos = _parse_seq(lines, pos, indent)
            else:
                mapping[key] = None
        else:
            mapping[key] = _scalar(value_text, lineno)
    return mapping, pos


def _parse_seq(lines, pos, indent):
    items: list = []
    while pos < len(lines):
        lineno, line_indent, line_text = lines[pos]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YamlSubsetError(f"line {lineno}: unexpected indentation")
        if not (line_text.startswith("- ") or line_text == "-"):
            break
        item_text = line_text[1:].strip()
        pos += 1
        if item_text == "":
            if pos < len(lines) and lines[pos][1] > indent:
                item_value, pos = _parse_block(lines, pos, lines[pos][1])
                items.append(item_value)
            else:
                items.append(None)
            continue
        if _KEY_RE.match(item_text) and not item_text.startswith(("'", '"')):
            # Mapping item: "- key: v" followed by keys indented to the item column.
            item_indent = line_indent + (len(line_text) - len(item_text))
            item_lines = [(lineno, item_indent, item_text)]
            next_pos = pos
            while next_pos < len(lines) and lines[next_pos][1] >= item_indent:
                item_lines.append(lines[next_pos])
                next_pos += 1
            item_value, consumed = _parse_map(item_lines, 0, item_indent)
            if consumed != len(item_lines):
                raise YamlSubsetError(f"line {item_lines[consumed][0]}: unexpected indentation")
            items.append(item_value)
            pos = next_pos
        else:
            items.append(_scalar(item_text, lineno))
    return items, pos


def load_file(path) -> object:
    with open(path, "r", encoding="utf-8") as fh:
        return loads(fh.read())
