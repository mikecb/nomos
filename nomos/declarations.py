"""Declarations: the files an item is built from (DESIGN 9.2, STACK 90).

Where an item is declared, changing it live makes a new deviation between
the declaration and the world, which the next delivery undoes. So a
remediation of a declared item is a change to the declaration: a pull
request against the file, which the repository's own review and delivery
then carry.

This reads Terraform, the first kind of declaration: which resources a file
declares, by their type and their name in the world. It is not a Terraform
parser. It finds top-level `resource` blocks by matching braces, outside
strings and comments, and reads an attribute only where it is a literal or
a reference to another resource. Anything it cannot read, it leaves alone.

A fix is a pure function from the file's text and the action's parameters
to the new text, or None if the file does not declare the item. It is
given the text read fresh from the repository, never a copy kept in Nomos.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_RESOURCE = re.compile(r'^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.M)
_ATTR = r'^[ \t]*{name}[ \t]*=[ \t]*(?:"([^"\n]*)"|([A-Za-z0-9_.\-]+))[ \t]*(?:#.*|//.*)?$'
# The resource types Nomos reads from a declaration, and the attribute that
# names the thing in the world.
NAMED_BY = {"aws_s3_bucket": "bucket"}


@dataclass(frozen=True)
class Block:
    type: str
    label: str
    start: int  # the offset of `resource`
    open: int  # the offset of its `{`
    end: int  # the offset just past its `}`
    body: str

    def attr(self, name: str) -> str | None:
        """An attribute's literal value, or the reference it is set to."""
        m = re.search(_ATTR.format(name=re.escape(name)), self.body, re.M)
        if not m:
            return None
        return m.group(1) if m.group(1) is not None else m.group(2)

    def literal(self, name: str) -> str | None:
        """An attribute's value where it is a plain string, not a reference
        or an interpolation: only then is it the thing's name in the world."""
        m = re.search(_ATTR.format(name=re.escape(name)), self.body, re.M)
        return m.group(1) if m and m.group(1) and "${" not in m.group(1) else None


def _close(text: str, i: int) -> int | None:
    """The offset just past the brace that closes the one at `i`."""
    depth, n, quote = 0, len(text), False
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == '"':
                quote = False
        elif c == '"':
            quote = True
        elif c == "#" or text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        elif text.startswith("/*", i):
            e = text.find("*/", i + 2)
            i = n if e < 0 else e + 2
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def blocks(text: str) -> list[Block]:
    out = []
    for m in _RESOURCE.finditer(text):
        end = _close(text, m.end() - 1)
        if end is None:
            continue  # not a whole block: leave it alone
        out.append(Block(m.group(1), m.group(2), m.start(), m.end() - 1, end,
                         text[m.end() : end - 1]))  # fmt: skip
    return out


def declared(text: str) -> list[tuple[str, str]]:
    """(resource type, name in the world) for each resource Nomos reads."""
    return [
        (b.type, name)
        for b in blocks(text)
        if b.type in NAMED_BY and (name := b.literal(NAMED_BY[b.type]))
    ]


# -- fixes -------------------------------------------------------------------------------

_BLOCK_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls",
                "restrict_public_buckets")  # fmt: skip


def s3_block_public_access(text: str, params: dict) -> str | None:
    """Turn on all four public access blocks for the bucket the file
    declares: in its `aws_s3_bucket_public_access_block`, or in a new one
    after the bucket. None if the file does not declare the bucket; the
    text unchanged if it is already so."""
    bucket = params["bucket"]
    found = blocks(text)
    decl = next(
        (b for b in found if b.type == "aws_s3_bucket" and b.literal("bucket") == bucket), None
    )
    if decl is None:
        return None
    refs = {bucket, f"aws_s3_bucket.{decl.label}.id", f"aws_s3_bucket.{decl.label}.bucket"}
    pab = next(
        (b for b in found
         if b.type == "aws_s3_bucket_public_access_block" and b.attr("bucket") in refs),
        None,
    )  # fmt: skip
    if pab is not None:
        body = pab.body
        for flag in _BLOCK_FLAGS:
            line = re.compile(_ATTR.format(name=flag), re.M)
            if line.search(body):
                body = line.sub(lambda m, f=flag: m.group(0).split("=")[0] + "= true", body)
            else:
                body = body.rstrip() + f"\n  {flag} = true\n"
        return text[: pab.open + 1] + body + text[pab.end - 1 :]
    taken = {b.label for b in found if b.type == "aws_s3_bucket_public_access_block"}
    label = decl.label if decl.label not in taken else f"{decl.label}_nomos"
    width = max(len(f) for f in _BLOCK_FLAGS)
    flags = "\n".join(f"  {f.ljust(width)} = true" for f in _BLOCK_FLAGS)
    added = (
        f'\n\nresource "aws_s3_bucket_public_access_block" "{label}" {{\n'
        f"  bucket = aws_s3_bucket.{decl.label}.id\n\n{flags}\n}}"
    )
    return text[: decl.end] + added + text[decl.end :]
