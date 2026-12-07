"""Collect every _("…") key and the lookup tables (EDE_DE, STATUS_DE, KIND_DE, TYPES, FIELD_DE,
EXPORT_FORMATS) from app/, plus the DNS provider labels, hints and help texts.

Prints the keys as JSON; tests/test_i18n.py compares them with app/i18n_en.py."""
import ast
import json
import pathlib
import sys

TABLES = ("EDE_DE", "STATUS_DE", "KIND_DE", "TYPES", "FIELD_DE")
# language-neutral provider labels (brand names, English terms); _() returns them unchanged
NEUTRAL = {"IONOS", "Hetzner (Console / Cloud DNS)", "INWX", "netcup", "Cloudflare", "deSEC", "DigitalOcean",
           "OVH", "Application Key", "Application Secret", "Consumer Key", "Port"}
keys: list[str] = []


def lit(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def add(s):
    if s and s not in keys and s not in NEUTRAL:
        keys.append(s)


def _assigned_name(n):
    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
        return n.targets[0].id
    if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
        return n.target.id
    return None


def _call_name(n):
    if isinstance(n, ast.Call):
        if isinstance(n.func, ast.Name):
            return n.func.id
        if isinstance(n.func, ast.Attribute):
            return n.func.attr
    return None


for f in sorted(pathlib.Path("app").glob("*.py")):
    tree = ast.parse(f.read_text())
    for n in ast.walk(tree):
        # _("…") calls; adjacent string literals are already joined by the parser
        if _call_name(n) == "_" and isinstance(n.func, ast.Name) and n.args:
            add(lit(n.args[0]))
        name = _assigned_name(n)
        value = n.value if name else None
        if name in TABLES and isinstance(value, ast.Dict):
            for v in value.values:
                add(lit(v))
        if name == "EXPORT_FORMATS" and isinstance(value, ast.Dict):
            for v in value.values:
                if isinstance(v, ast.Tuple) and v.elts:
                    add(lit(v.elts[0]))
        # DNS providers: Provider(id, label, plugin, (Field(key, label, hint=…), …), help=…)
        if f.name == "dns_providers.py" and _call_name(n) == "Provider":
            if len(n.args) > 1:
                add(lit(n.args[1]))
            for kw in n.keywords:
                if kw.arg == "help":
                    add(lit(kw.value))
        if f.name == "dns_providers.py" and _call_name(n) == "Field":
            if len(n.args) > 1:
                add(lit(n.args[1]))
            for kw in n.keywords:
                if kw.arg == "hint":
                    add(lit(kw.value))

if __name__ == "__main__":
    print(json.dumps(keys, ensure_ascii=False, indent=0))
    print(len(keys), file=sys.stderr)
