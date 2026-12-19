"""Linear-time Thompson NFA regular expression matcher for bundle-supplied definitions.

Executes regular expressions in guaranteed O(|states| * |text|) time with zero
backtracking, preventing catastrophic ReDoS from untrusted `DefinitionPublished`
`pattern` and `keys` expressions while matching the regular subset accepted by
Provenance v2 definitions and Rust's `regex` crate.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

MAX_PATTERN_CHARS = 4096
MAX_NFA_STATES = 4096
MAX_GROUP_DEPTH = 64

_EPS = 0
_START = 1
_END = 2
_CHAR = 3
_MATCH = 4

_ASCII_SPACE = frozenset(" \t\n\r\f\v")
_ASCII_DIGIT = frozenset("0123456789")
_ASCII_WORD = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")


class LinearRegexError(ValueError):
    """Raised when a definition regular expression is invalid, non-regular, or too large."""


# ---------------------------------------------------------------------------
# AST nodes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _AstAnchor:
    is_start: bool


@dataclass(frozen=True)
class _AstMatcher:
    ascii_bits: int
    unicode_pred: Callable[[str], bool]


@dataclass(frozen=True)
class _AstConcat:
    items: tuple[_AstNode, ...]


@dataclass(frozen=True)
class _AstAlt:
    branches: tuple[_AstNode, ...]


@dataclass(frozen=True)
class _AstRepeat:
    child: _AstNode
    min_count: int
    max_count: int | None  # None means unbounded


_AstNode = _AstAnchor | _AstMatcher | _AstConcat | _AstAlt | _AstRepeat


def _make_literal_matcher(ch: str) -> _AstMatcher:
    code = ord(ch)
    if code < 128:
        return _AstMatcher(1 << code, _never_match)
    target = ch
    return _AstMatcher(0, lambda c, t=target: c == t)


def _never_match(_ch: str) -> bool:
    return False


def _dot_unicode_match(ch: str) -> bool:
    return ch != "\n"


def _make_dot_matcher() -> _AstMatcher:
    all_ascii = ((1 << 128) - 1) ^ (1 << ord("\n"))
    return _AstMatcher(all_ascii, _dot_unicode_match)


def _shorthand_pred(code: str) -> tuple[int, Callable[[str], bool]]:
    if code == "d":
        bits = 0
        for ch in _ASCII_DIGIT:
            bits |= 1 << ord(ch)
        return bits, _never_match
    if code == "D":
        bits = (1 << 128) - 1
        for ch in _ASCII_DIGIT:
            bits ^= 1 << ord(ch)
        return bits, lambda _c: True
    if code == "w":
        bits = 0
        for ch in _ASCII_WORD:
            bits |= 1 << ord(ch)
        return bits, _never_match
    if code == "W":
        bits = (1 << 128) - 1
        for ch in _ASCII_WORD:
            bits ^= 1 << ord(ch)
        return bits, lambda _c: True
    if code == "s":
        bits = 0
        for ch in _ASCII_SPACE:
            bits |= 1 << ord(ch)
        return bits, str.isspace
    if code == "S":
        bits = (1 << 128) - 1
        for ch in _ASCII_SPACE:
            bits ^= 1 << ord(ch)
        return bits, lambda c: not c.isspace()
    raise LinearRegexError(f"unsupported escape shorthand: \\{code}")


def _make_char_class_matcher(
    *,
    negated: bool,
    singles: frozenset[str],
    ranges: tuple[tuple[int, int], ...],
    shorthands: tuple[str, ...],
) -> _AstMatcher:
    shorthand_preds = tuple(_shorthand_pred(s) for s in shorthands)
    ascii_bits = 0
    for ch in singles:
        o = ord(ch)
        if o < 128:
            ascii_bits |= 1 << o
    for lo, hi in ranges:
        if lo < 128:
            top = min(hi, 127)
            for code in range(lo, top + 1):
                ascii_bits |= 1 << code
    for s_bits, _ in shorthand_preds:
        ascii_bits |= s_bits

    uni_singles = frozenset(ch for ch in singles if ord(ch) >= 128)
    uni_ranges = tuple((lo, hi) for lo, hi in ranges if hi >= 128)
    uni_fns = tuple(fn for _, fn in shorthand_preds)

    if negated:
        ascii_bits = ((1 << 128) - 1) ^ ascii_bits

    def _matches_unicode(ch: str) -> bool:
        hit = ch in uni_singles
        if not hit and uni_ranges:
            o = ord(ch)
            hit = any(lo <= o <= hi for lo, hi in uni_ranges)
        if not hit and uni_fns:
            hit = any(fn(ch) for fn in uni_fns)
        return (not hit) if negated else hit

    return _AstMatcher(ascii_bits, _matches_unicode)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


_SIMPLE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "f": "\f",
    "v": "\v",
    "0": "\0",
}


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.pat = pattern
        self.n = len(pattern)
        self.pos = 0
        self.depth = 0

    def parse(self) -> _AstNode:
        node = self._parse_alt()
        if self.pos != self.n:
            raise LinearRegexError(f"unexpected character {self.pat[self.pos]!r} at {self.pos}")
        return node

    def _parse_alt(self) -> _AstNode:
        branches = [self._parse_concat()]
        while self.pos < self.n and self.pat[self.pos] == "|":
            self.pos += 1
            branches.append(self._parse_concat())
        if len(branches) == 1:
            return branches[0]
        return _AstAlt(tuple(branches))

    def _parse_concat(self) -> _AstNode:
        items: list[_AstNode] = []
        while self.pos < self.n and self.pat[self.pos] not in "|)":
            items.append(self._parse_piece())
        if len(items) == 1:
            return items[0]
        return _AstConcat(tuple(items))

    def _parse_piece(self) -> _AstNode:
        atom = self._parse_atom()
        if self.pos >= self.n:
            return atom
        ch = self.pat[self.pos]
        if ch in "*+?":
            if isinstance(atom, _AstAnchor):
                raise LinearRegexError("cannot quantify anchor")
            self.pos += 1
            if self.pos < self.n and self.pat[self.pos] == "?":
                self.pos += 1  # lazy modifier has identical boolean match semantics
            if ch == "*":
                node: _AstNode = _AstRepeat(atom, 0, None)
            elif ch == "+":
                node = _AstRepeat(atom, 1, None)
            else:
                node = _AstRepeat(atom, 0, 1)
            if self.pos < self.n and self.pat[self.pos] in "*+?":
                raise LinearRegexError("chained quantifiers are not permitted")
            return node
        if ch == "{":
            bounds = self._try_parse_braces()
            if bounds is not None:
                if isinstance(atom, _AstAnchor):
                    raise LinearRegexError("cannot quantify anchor")
                min_c, max_c = bounds
                if self.pos < self.n and self.pat[self.pos] == "?":
                    self.pos += 1
                if self.pos < self.n and self.pat[self.pos] in "*+?":
                    raise LinearRegexError("chained quantifiers are not permitted")
                return _AstRepeat(atom, min_c, max_c)
        return atom

    def _try_parse_braces(self) -> tuple[int, int | None] | None:
        save = self.pos
        self.pos += 1  # skip '{'
        start_digits = self.pos
        while self.pos < self.n and self.pat[self.pos].isdigit():
            self.pos += 1
        if self.pos == start_digits:
            self.pos = save
            return None
        min_c = int(self.pat[start_digits : self.pos])
        if self.pos >= self.n:
            self.pos = save
            return None
        if self.pat[self.pos] == "}":
            self.pos += 1
            if min_c > MAX_NFA_STATES:
                raise LinearRegexError("repetition bound too large")
            return (min_c, min_c)
        if self.pat[self.pos] != ",":
            self.pos = save
            return None
        self.pos += 1  # skip ','
        max_start = self.pos
        while self.pos < self.n and self.pat[self.pos].isdigit():
            self.pos += 1
        if self.pos >= self.n or self.pat[self.pos] != "}":
            self.pos = save
            return None
        max_c: int | None = (
            None if self.pos == max_start else int(self.pat[max_start : self.pos])
        )
        self.pos += 1  # skip '}'
        if max_c is not None and max_c < min_c:
            raise LinearRegexError("repetition upper bound less than lower bound")
        if min_c > MAX_NFA_STATES or (max_c is not None and max_c > MAX_NFA_STATES):
            raise LinearRegexError("repetition bound too large")
        return (min_c, max_c)

    def _parse_atom(self) -> _AstNode:
        ch = self.pat[self.pos]
        if ch in "*+?":
            raise LinearRegexError(f"nothing to repeat at {self.pos}")
        if ch == "^":
            self.pos += 1
            return _AstAnchor(is_start=True)
        if ch == "$":
            self.pos += 1
            return _AstAnchor(is_start=False)
        if ch == ".":
            self.pos += 1
            return _make_dot_matcher()
        if ch == "(":
            self.pos += 1
            self.depth += 1
            if self.depth > MAX_GROUP_DEPTH:
                raise LinearRegexError("regex group nesting too deep")
            if self.pos < self.n and self.pat[self.pos] == "?":
                if self.pos + 1 < self.n and self.pat[self.pos + 1] == ":":
                    self.pos += 2
                else:
                    raise LinearRegexError("unsupported group extension (?...)")
            inner = self._parse_alt()
            if self.pos >= self.n or self.pat[self.pos] != ")":
                raise LinearRegexError("unclosed group '('")
            self.pos += 1
            self.depth -= 1
            return inner
        if ch == "[":
            return self._parse_char_class()
        if ch == "\\":
            return self._parse_escape_atom()
        self.pos += 1
        return _make_literal_matcher(ch)

    def _parse_hex_char(self, count: int) -> str:
        if self.pos + count > self.n:
            raise LinearRegexError("truncated hex escape")
        hex_str = self.pat[self.pos : self.pos + count]
        try:
            code = int(hex_str, 16)
        except ValueError as exc:
            raise LinearRegexError(f"invalid hex escape: {hex_str!r}") from exc
        if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
            raise LinearRegexError("invalid Unicode scalar value in escape")
        self.pos += count
        return chr(code)

    def _parse_escape_value(self, *, in_class: bool) -> tuple[str, str]:
        """Parse an escape after '\\'; returns ('lit', char) | ('shorthand', code) | ('anchor', 'A'|'Z')."""
        if self.pos >= self.n:
            raise LinearRegexError("trailing backslash")
        ch = self.pat[self.pos]
        self.pos += 1
        if ch in _SIMPLE_ESCAPES:
            return ("lit", _SIMPLE_ESCAPES[ch])
        if ch in "dDwWsS":
            return ("shorthand", ch)
        if not in_class and ch in ("A", "Z", "z"):
            return ("anchor", "A" if ch == "A" else "Z")
        if ch == "x":
            return ("lit", self._parse_hex_char(2))
        if ch == "u":
            if self.pos < self.n and self.pat[self.pos] == "{":
                self.pos += 1
                end = self.pat.find("}", self.pos)
                if end == -1 or end == self.pos or end - self.pos > 6:
                    raise LinearRegexError("invalid \\u{...} escape")
                hex_str = self.pat[self.pos : end]
                try:
                    code = int(hex_str, 16)
                except ValueError as exc:
                    raise LinearRegexError("invalid \\u{...} hex digits") from exc
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    raise LinearRegexError("invalid Unicode scalar value in \\u{...}")
                self.pos = end + 1
                return ("lit", chr(code))
            return ("lit", self._parse_hex_char(4))
        if ch.isdigit() or ch.isalpha():
            raise LinearRegexError(f"unsupported or non-regular escape: \\{ch}")
        return ("lit", ch)

    def _parse_escape_atom(self) -> _AstNode:
        self.pos += 1  # skip '\\'
        kind, val = self._parse_escape_value(in_class=False)
        if kind == "anchor":
            return _AstAnchor(is_start=(val == "A"))
        if kind == "shorthand":
            bits, fn = _shorthand_pred(val)
            return _AstMatcher(bits, fn)
        return _make_literal_matcher(val)

    def _parse_char_class(self) -> _AstMatcher:
        self.pos += 1  # skip '['
        if self.pos >= self.n:
            raise LinearRegexError("unclosed character class '['")
        negated = False
        if self.pat[self.pos] == "^":
            negated = True
            self.pos += 1

        singles: set[str] = set()
        ranges: list[tuple[int, int]] = []
        shorthands: list[str] = []
        first = True

        while self.pos < self.n:
            ch = self.pat[self.pos]
            if ch == "]" and not first:
                self.pos += 1
                return _make_char_class_matcher(
                    negated=negated,
                    singles=frozenset(singles),
                    ranges=tuple(ranges),
                    shorthands=tuple(shorthands),
                )
            first = False
            item_kind, item_val = self._parse_class_item()
            if (
                item_kind == "lit"
                and self.pos + 1 < self.n
                and self.pat[self.pos] == "-"
                and self.pat[self.pos + 1] != "]"
            ):
                self.pos += 1  # skip '-'
                end_kind, end_val = self._parse_class_item()
                if end_kind != "lit":
                    raise LinearRegexError("invalid range endpoint in character class")
                lo, hi = ord(item_val), ord(end_val)
                if lo > hi:
                    raise LinearRegexError("reversed range in character class")
                ranges.append((lo, hi))
            elif item_kind == "lit":
                singles.add(item_val)
            else:
                shorthands.append(item_val)

        raise LinearRegexError("unclosed character class '['")

    def _parse_class_item(self) -> tuple[str, str]:
        ch = self.pat[self.pos]
        self.pos += 1
        if ch == "\\":
            return self._parse_escape_value(in_class=True)
        return ("lit", ch)


# ---------------------------------------------------------------------------
# Thompson NFA Compiler & Bitmask Simulator
# ---------------------------------------------------------------------------


class _NfaBuilder:
    def __init__(self) -> None:
        self.kinds: list[int] = []
        self.out1: list[int] = []
        self.out2: list[int] = []
        self.ascii_bits: list[int] = []
        self.unicode_preds: list[Callable[[str], bool]] = []

    def add_state(
        self,
        kind: int,
        out1: int = -1,
        out2: int = -1,
        ascii_bits: int = 0,
        unicode_pred: Callable[[str], bool] = _never_match,
    ) -> int:
        if len(self.kinds) >= MAX_NFA_STATES:
            raise LinearRegexError("regex exceeds maximum NFA state limit")
        idx = len(self.kinds)
        self.kinds.append(kind)
        self.out1.append(out1)
        self.out2.append(out2)
        self.ascii_bits.append(ascii_bits)
        self.unicode_preds.append(unicode_pred)
        return idx

    def compile_node(self, node: _AstNode) -> tuple[int, int]:
        if isinstance(node, _AstAnchor):
            end = self.add_state(_EPS)
            start = self.add_state(_START if node.is_start else _END, out1=end)
            return (start, end)
        if isinstance(node, _AstMatcher):
            end = self.add_state(_EPS)
            start = self.add_state(
                _CHAR,
                out1=end,
                ascii_bits=node.ascii_bits,
                unicode_pred=node.unicode_pred,
            )
            return (start, end)
        if isinstance(node, _AstConcat):
            if not node.items:
                s = self.add_state(_EPS)
                return (s, s)
            start, cur_end = self.compile_node(node.items[0])
            for item in node.items[1:]:
                s2, e2 = self.compile_node(item)
                self.out1[cur_end] = s2
                cur_end = e2
            return (start, cur_end)
        if isinstance(node, _AstAlt):
            end = self.add_state(_EPS)
            cur_start, b_end = self.compile_node(node.branches[0])
            self.out1[b_end] = end
            for branch in node.branches[1:]:
                bs, be = self.compile_node(branch)
                self.out1[be] = end
                cur_start = self.add_state(_EPS, out1=cur_start, out2=bs)
            return (cur_start, end)
        # _AstRepeat
        parts: list[tuple[int, int]] = []
        for _ in range(node.min_count):
            parts.append(self.compile_node(node.child))
        if node.max_count is None:
            # child*
            cs, ce = self.compile_node(node.child)
            end = self.add_state(_EPS)
            start = self.add_state(_EPS, out1=cs, out2=end)
            self.out1[ce] = cs
            self.out2[ce] = end
            parts.append((start, end))
        else:
            for _ in range(node.max_count - node.min_count):
                cs, ce = self.compile_node(node.child)
                end = self.add_state(_EPS)
                start = self.add_state(_EPS, out1=cs, out2=end)
                self.out1[ce] = end
                parts.append((start, end))
        if not parts:
            s = self.add_state(_EPS)
            return (s, s)
        start, cur_end = parts[0]
        for s2, e2 in parts[1:]:
            self.out1[cur_end] = s2
            cur_end = e2
        return (start, cur_end)


class LinearRegex:
    """Compiled linear-time Thompson NFA matcher."""

    __slots__ = (
        "_ascii_bits",
        "_char_mask",
        "_eps_ff",
        "_eps_ft",
        "_eps_tf",
        "_eps_tt",
        "_match_bit",
        "_outs",
        "_start",
        "_unicode_preds",
    )

    def __init__(self, builder: _NfaBuilder, start: int, match_state: int) -> None:
        n = len(builder.kinds)
        self._start = start
        self._match_bit = 1 << match_state
        self._outs = tuple(builder.out1)
        self._ascii_bits = tuple(builder.ascii_bits)
        self._unicode_preds = tuple(builder.unicode_preds)

        char_mask = 0
        for i, kind in enumerate(builder.kinds):
            if kind == _CHAR:
                char_mask |= 1 << i
        self._char_mask = char_mask
        keep_mask = char_mask | self._match_bit

        def _compute_eps(allow_start: bool, allow_end: bool) -> tuple[int, ...]:
            table: list[int] = [0] * n
            kinds = builder.kinds
            out1 = builder.out1
            out2 = builder.out2
            for s0 in range(n):
                visited = 1 << s0
                stack = [s0]
                while stack:
                    cur = stack.pop()
                    k = kinds[cur]
                    if k == _EPS:
                        nxt1 = out1[cur]
                        if nxt1 >= 0 and not (visited & (1 << nxt1)):
                            visited |= 1 << nxt1
                            stack.append(nxt1)
                        nxt2 = out2[cur]
                        if nxt2 >= 0 and not (visited & (1 << nxt2)):
                            visited |= 1 << nxt2
                            stack.append(nxt2)
                    elif (k == _START and allow_start) or (k == _END and allow_end):
                        nxt1 = out1[cur]
                        if nxt1 >= 0 and not (visited & (1 << nxt1)):
                            visited |= 1 << nxt1
                            stack.append(nxt1)
                table[s0] = visited & keep_mask
            return tuple(table)

        self._eps_ff = _compute_eps(False, False)
        self._eps_tf = _compute_eps(True, False)
        self._eps_ft = _compute_eps(False, True)
        self._eps_tt = _compute_eps(True, True)

    def search(self, text: str) -> bool:
        """Return True iff `text` contains a match for this regex (linear time O(|states|*|text|))."""
        n = len(text)
        start = self._start
        match_bit = self._match_bit
        active = self._eps_tt[start] if n == 0 else self._eps_tf[start]
        if active & match_bit:
            return True
        if n == 0:
            return False
        if self._eps_ft[start] & match_bit:
            return True

        char_mask = self._char_mask
        outs = self._outs
        ascii_bits = self._ascii_bits
        unicode_preds = self._unicode_preds
        eps_ff = self._eps_ff
        eps_ft = self._eps_ft
        last_idx = n - 1

        for idx, ch in enumerate(text):
            next_eps = eps_ft if idx == last_idx else eps_ff
            nxt = next_eps[start]
            m = active & char_mask
            code = ord(ch)
            if code < 128:
                char_bit = 1 << code
                while m:
                    lsb = m & -m
                    s = lsb.bit_length() - 1
                    m ^= lsb
                    if ascii_bits[s] & char_bit:
                        nxt |= next_eps[outs[s]]
            else:
                while m:
                    lsb = m & -m
                    s = lsb.bit_length() - 1
                    m ^= lsb
                    if unicode_preds[s](ch):
                        nxt |= next_eps[outs[s]]
            if nxt & match_bit:
                return True
            if nxt == 0:
                return False
            active = nxt
        return False


@lru_cache(maxsize=512)
def compile_linear_regex(pattern: str) -> LinearRegex:
    """Compile a Provenance v2 definition regular expression into a linear-time Thompson NFA."""
    if not isinstance(pattern, str) or len(pattern) > MAX_PATTERN_CHARS:
        raise LinearRegexError("pattern exceeds maximum length")
    ast = _Parser(pattern).parse()
    builder = _NfaBuilder()
    start, end = builder.compile_node(ast)
    match_state = builder.add_state(_MATCH)
    builder.out1[end] = match_state
    return LinearRegex(builder, start, match_state)
