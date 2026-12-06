import argparse
import itertools
import logging
import re
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Tuple,
    cast,
)

from yaramod import (  # type: ignore
    AllExpression,
    AndExpression,
    AnyExpression,
    EqExpression,
    GtExpression,
    GeExpression,
    LtExpression,
    LeExpression,
    IdExpression,
    IntLiteralExpression,
    OfExpression,
    OrExpression,
    ParenthesesExpression,
    Regexp,
    RegexpConcat,
    RegexpExpression,
    RegexpGroup,
    RegexpOr,
    RegexpText,
    SetExpression,
    String,
    StringAtExpression,
    StringCountExpression,
    StringExpression,
    StringInRangeExpression,
    StringWildcardExpression,
    ObservingVisitor,
    ThemExpression,
    Yaramod,
)


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(data, itertools.cycle(key)))


class YaraParseError(Exception):
    pass


class UrsaExpression:
    """Represents a single Ursadb SELECT expression body. In the future
    this may be represented as an expression tree, for example.

    Examples of valid expressions are:

    "xyz"
    "xyz" & "www"
    ({112233} | "xxx") & "hmm"

    Some UrsaExpressions are "degenerate" expressions - this means that
    they have no useful checks and UrsaDb can't do anything with them.
    Some examples are "", ("" | "abc") or min 2 of ("", "", "abc").
    """

    def __init__(self, query: str, is_degenerate: bool) -> None:
        self.query = query
        self.is_degenerate = is_degenerate

    @classmethod
    def literal(cls, some_string: bytes) -> "UrsaExpression":
        is_degenerate = len(some_string) < 3
        return cls(f"{{{some_string.hex()}}}", is_degenerate)

    @classmethod
    def and_(cls, *args: "UrsaExpression") -> "UrsaExpression":
        if not args:
            return cls.literal(b"")
        is_degenerate = all(x.is_degenerate for x in args)
        return cls(f"({' & '.join(x.query for x in args)})", is_degenerate)

    @classmethod
    def or_(cls, *args: "UrsaExpression") -> "UrsaExpression":
        if not args:
            return cls.literal(b"")
        is_degenerate = any(x.is_degenerate for x in args)
        return cls(f"({' | '.join(x.query for x in args)})", is_degenerate)

    @classmethod
    def min_of(cls, howmany: int, *of: "UrsaExpression") -> "UrsaExpression":
        if not of:
            return cls.literal(b"")
        is_degenerate = sum(x.is_degenerate for x in of) >= howmany
        return cls(
            f"(min {howmany} of ({', '.join(x.query for x in of)}))",
            is_degenerate,
        )


class YaraRuleData:
    def __init__(self, rule, context: Dict[str, "YaraRuleData"]) -> None:
        self.rule = rule
        self.context = context
        self.__parsed: Optional[UrsaExpression] = None

    def __parse_internal(self) -> UrsaExpression:
        strings = {}
        anonymous_no = 0

        for string in self.rule.strings:
            if string.identifier == "$":
                # Each anonymous string has the same identifier in Yaramod.
                strings[f"{string.identifier}#{anonymous_no}"] = string
                anonymous_no += 1
            else:
                strings[string.identifier] = string

        parser = RuleParseEngine(strings, self.context)
        result = parser.traverse(self.rule.condition)
        if result is not None:
            return result
        return UrsaExpression.literal(b"")

    def parse(self) -> UrsaExpression:
        if self.__parsed is None:
            self.__parsed = self.__parse_internal()
        return self.__parsed

    @property
    def name(self) -> str:
        return self.rule.name

    @property
    def is_global(self) -> bool:
        return self.rule.is_global

    @property
    def is_private(self) -> bool:
        return self.rule.is_private


# Escapes YARA-X reads as something else than the letter itself, which is
# what libyara reads them as: vertical tab, start and end of the data, a
# code point.
_YARAX_ESCAPES = "vAzuU"
# What can be the inside of a counted repetition for YARA-X, which skips
# whitespace there: {1,2}, { 1 , 2 }.
_REPEAT = re.compile(r"\{([\d\s,]*\d[\d\s,]*)\}")


def _spaced_repeat(body: str) -> bool:
    """Whether libyara reads a counted repetition as text, where YARA-X
    skips the whitespace in it. libyara only skips spaces, and none right
    after { before a number or right before }."""
    return (
        any(c.isspace() and c != " " for c in body)
        or body[-1] == " "
        or (body[0] == " " and body.lstrip(" ")[:1].isdigit())
    )


def _regex_difference(regex: str) -> Optional[str]:
    """What in a regex libyara and YARA-X read differently, if anything.
    `regex` holds one character per byte of the source.

    YARA-X takes the regex syntax of Rust's regex crate, libyara takes the
    same text as literal characters wherever it doesn't know a construct.
    """
    in_class = False
    i = 0
    while i < len(regex):
        c, ahead = regex[i], regex[i + 1 : i + 2]
        if c == "\\":
            if ahead and ahead in _YARAX_ESCAPES:
                return f"the escape \\{ahead}"
            if ahead == "b" and regex[i + 2 : i + 3] == "{" and not in_class:
                return "a word boundary \\b{...}"
            i += 2
            continue
        if ord(c) > 127 and ahead in ("*", "+", "?", "{"):
            # libyara repeats the last byte of the character, YARA-X all.
            return "a repeated non-ASCII character"
        if in_class:
            if c == "[" or regex[i : i + 2] in ("&&", "--", "~~"):
                return "a [, &&, -- or ~~ inside a character class"
            in_class = c != "]"
        elif c == "[":
            in_class = True
            i += 1
            # A ] right at the start, or after ^, is a literal one.
            i += regex[i : i + 1] == "^"
            i += regex[i : i + 1] == "]"
            continue
        elif c == "{":
            repeat = _REPEAT.match(regex, i)
            if repeat and _spaced_repeat(repeat[1]):
                return "a repetition with whitespace libyara doesn't skip"
        i += 1
    return None


class _ConditionRegexps(ObservingVisitor):
    """The regexes of a condition (`matches /.../`)."""

    def __init__(self) -> None:
        super().__init__()
        self.found: List[Any] = []

    # yaramod takes None as "go on", which its stubs don't say.
    def visit_RegexpExpression(  # ty: ignore[incompatible-method-override]
        self, arg0: RegexpExpression
    ) -> None:
        self.found.append(arg0.regexp_string)


def engine_differences(
    rules: List[YaraRuleData],
) -> Tuple[List[str], List[str]]:
    """Strings and condition regexes that both libyara and YARA-X compile,
    but where the two can disagree about a file. Returns (refused,
    warned), one line each.

    Refused, because each engine matches files the other doesn't, so the
    rule means something else before and after the switch:
    - `xor` with `fullword`: libyara checks that the bytes around a match
      are not alphanumeric as they are in the file, YARA-X after XORing
      them with the key. Without `fullword` both agree, and match a
      superset of either.
    - regexes, in strings and in conditions, using syntax only YARA-X
      knows: POSIX and nested classes, class set operations, the escapes
      in _YARAX_ESCAPES, \\b{start} and the like, a counted repetition
      with whitespace libyara doesn't skip. libyara takes such text
      literally. And a quantifier after a non-ASCII character, which
      libyara applies to its last byte only.

    Warned: `base64` and `base64wide`. libyara also matches some encodings
    of other text that share the pattern's middle bytes, YARA-X doesn't.
    So YARA-X finds a subset, and what it drops are libyara's false
    positives.
    """
    refused, warned = [], []

    def regex_refusal(where: str, regex: Any) -> None:
        found = _regex_difference(regex.pure_text.decode("latin-1"))
        if found:
            refused.append(
                f"{where} has {found} in a regex, which libyara and "
                "YARA-X read differently (spell it the same for both, "
                "like [0-9] or \\x0b)"
            )

    for rule in rules:
        for string in rule.rule.strings:
            where = f"{rule.name}: {string.identifier}"
            if string.is_xor and string.is_fullword:
                refused.append(
                    f"{where} uses xor with fullword, which libyara and "
                    "YARA-X read differently (drop fullword to match "
                    "everything either of them matches)"
                )
            elif string.is_regexp:
                regex_refusal(where, string)
            if string.is_base64 or string.is_base64_wide:
                warned.append(
                    f"{where} uses base64, where libyara has false "
                    "positives that YARA-X doesn't"
                )
        in_condition = _ConditionRegexps()
        rule.rule.condition.accept(in_condition)
        for regex in in_condition.found:
            regex_refusal(f"{rule.name}: the condition", regex)
    return refused, warned


def ursify_hex(hex_str: str) -> UrsaExpression:
    # Keep skipping the whole span from the first alternative to the last.
    tokens = re.finditer(
        r"\s+|(?P<byte>[0-9a-f]{2})|~?[0-9a-f?]{2}"
        r"|(?P<boundary>\[[^]]*\]|\(.*\))"
        r"|(?P<unknown>\S)",
        hex_str,
        re.IGNORECASE | re.DOTALL,
    )
    parts: List[UrsaExpression] = []
    literal = bytearray()
    shifted = False
    for token in tokens:
        if token.group("unknown"):
            return UrsaExpression.literal(b"")
        byte = token.group("byte")
        if byte:
            if not shifted:
                literal.extend(bytes.fromhex(byte))
        elif not token[0].isspace():
            if literal:
                parts.append(UrsaExpression.literal(bytes(literal)))
                literal.clear()
            # A leading wildcard after ~ could make the old translator emit
            # a shifted, unindexable literal. Keep the rest of that span broad.
            if token[0].startswith("~?"):
                shifted = True
            elif token.group("boundary"):
                shifted = False
    if literal:
        parts.append(UrsaExpression.literal(bytes(literal)))
    return UrsaExpression.and_(*parts)


def ursify_nocase_bytes(raw: bytes) -> UrsaExpression:
    out = []
    for byte in raw:
        c = bytes([byte])
        lower = c.lower()
        upper = c.upper()
        if lower == upper:
            out.append(c.hex())
        else:
            out.append(f"({lower.hex()}|{upper.hex()})")
    return UrsaExpression(f"{{{' '.join(out)}}}", True)


def encode_wide_bytes(raw: bytes) -> bytes:
    return bytes(x for y in raw for x in [y, 0])


_REGEX_ESCAPE = re.compile(
    rb"\\(x([0-9a-fA-F]{2})|[xuUpP]\{[^}]*\}?|u[0-9a-fA-F]{0,4}"
    rb"|U[0-9a-fA-F]{0,8}|[pP][a-zA-Z]?|[0-9]{1,3}|.)?",
    re.DOTALL,
)
_REGEX_ESCAPES = {
    b"n": b"\n",
    b"t": b"\t",
    b"r": b"\r",
    b"f": b"\f",
    b"a": b"\a",
    b"b": b"",
    b"B": b"",
}


def regex_literal_runs(text: bytes) -> Iterator[bytes]:
    literal = bytearray()
    pos = 0
    for match in _REGEX_ESCAPE.finditer(text):
        literal.extend(text[pos : match.start()])
        pos = match.end()
        escape, hex_byte = match.groups()
        if hex_byte is not None:
            literal.extend(bytes.fromhex(hex_byte.decode()))
        elif escape is not None and escape in _REGEX_ESCAPES:
            literal.extend(_REGEX_ESCAPES[escape])
        elif escape and len(escape) == 1 and escape in rb'\/.^$|?*+()[]{}-"':
            literal.extend(escape)
        elif literal:
            yield bytes(literal)
            literal.clear()

    literal.extend(text[pos:])
    if literal:
        yield bytes(literal)


def ursify_regex_text(
    text: bytes,
    is_ascii: bool,
    is_wide: bool,
    is_nocase: bool,
) -> Optional[UrsaExpression]:
    ursa_strings = [
        ursify_plain_string(
            literal, is_ascii=is_ascii, is_wide=is_wide, is_nocase=is_nocase
        )
        for literal in regex_literal_runs(text)
    ]

    if ursa_strings:
        if len(ursa_strings) == 1:
            return ursa_strings[0]
        else:
            return UrsaExpression.and_(*ursa_strings)
    else:
        return None


def flatten_regex_or_tree(unit: Any) -> Optional[List[bytes]]:
    if type(unit) is RegexpText:
        return [unit.text.encode()]
    elif type(unit) is RegexpOr:
        left = flatten_regex_or_tree(unit.left)
        right = flatten_regex_or_tree(unit.right)
        if not left or not right:
            return None
        return left + right
    elif type(unit) is RegexpConcat:
        chars = [flatten_regex_or_tree(u) for u in unit.units]
        string = b""
        for c in chars:
            if c is None:
                return None
            string += c[0]
        return [string]
    else:
        return None


def urisfy_regex_or_tree(
    unit: Any,
    is_ascii: bool,
    is_wide: bool,
    is_nocase: bool,
) -> Optional[UrsaExpression]:
    or_strings = flatten_regex_or_tree(unit)
    if or_strings and all(or_strings):
        or_ursa_strings: List[UrsaExpression] = []
        for s in or_strings:
            ursified_s = ursify_regex_text(
                s, is_ascii=is_ascii, is_wide=is_wide, is_nocase=is_nocase
            )
            if ursified_s:
                or_ursa_strings.append(ursified_s)
            else:
                return None

        if or_ursa_strings:
            return UrsaExpression.or_(*or_ursa_strings)
        else:
            return None
    else:
        return None


def urisfy_regex(
    regex: Any,
    is_ascii: bool = False,
    is_wide: bool = False,
    is_nocase: bool = False,
) -> Optional[UrsaExpression]:
    strings: List[UrsaExpression] = []

    if type(regex) is RegexpConcat:
        units = regex.units
        joined_string = b""
        for i, unit in enumerate(units):
            if type(unit) is RegexpText:
                joined_string += unit.text.encode()
            elif type(unit) is RegexpGroup:
                expression = urisfy_regex_or_tree(
                    unit.unit, is_ascii, is_wide, is_nocase
                )
                if expression:
                    strings.append(expression)

            if joined_string and (
                type(unit) is not RegexpText or i == len(units) - 1
            ):
                ursified_string = ursify_regex_text(
                    joined_string,
                    is_ascii=is_ascii,
                    is_wide=is_wide,
                    is_nocase=is_nocase,
                )
                if ursified_string:
                    strings.append(ursified_string)
                joined_string = b""
    else:
        expression = urisfy_regex_or_tree(regex, is_ascii, is_wide, is_nocase)
        if expression:
            strings.append(expression)

    if strings:
        return UrsaExpression.and_(*strings)
    else:
        return None


def has_unsupported_regex_syntax(text: bytes) -> bool:
    # Inspect the original regex. Yaramod can present these as literal text.
    for token in re.finditer(
        rb"\\.|(\[(?:\\.|[^\\\]])*\])|(\{[0-9,\s]+\})", text, re.DOTALL
    ):
        char_class, quantifier = token.groups()
        if char_class:
            if any(
                operator.group(1)
                for operator in re.finditer(
                    rb"\\.|(\[|&&|--|~~)", char_class[1:]
                )
            ):
                return True
        elif quantifier and re.search(rb"\s", quantifier):
            return True
    return False


def ursify_regex_string(string: Regexp) -> Optional[UrsaExpression]:
    if has_unsupported_regex_syntax(string.pure_text):
        return None

    is_nocase = string.is_nocase or "i" in string.suffix_modifiers
    regex_ascii = urisfy_regex(string.unit, is_ascii=True, is_nocase=is_nocase)
    regex_wide = urisfy_regex(string.unit, is_wide=True, is_nocase=is_nocase)

    if not regex_ascii or not regex_wide:
        return None

    if string.is_wide and not string.is_ascii:
        return regex_wide
    elif string.is_wide and string.is_ascii:
        return UrsaExpression.or_(regex_ascii, regex_wide)
    else:
        return regex_ascii


def ursify_plain_string(
    pure_text: bytes,
    is_ascii: bool = False,
    is_wide: bool = False,
    is_nocase: bool = False,
) -> UrsaExpression:
    text_ascii = pure_text
    text_wide = encode_wide_bytes(pure_text)

    if is_nocase:
        ursa_ascii = ursify_nocase_bytes(text_ascii)
        ursa_wide = ursify_nocase_bytes(text_wide)
    else:
        ursa_ascii = UrsaExpression.literal(text_ascii)
        ursa_wide = UrsaExpression.literal(text_wide)

    if is_wide and not is_ascii:
        return ursa_wide
    elif is_wide and is_ascii:
        return UrsaExpression.or_(ursa_ascii, ursa_wide)
    else:
        return ursa_ascii


def ursify_xor_string(string: String) -> UrsaExpression:
    text_ascii = string.pure_text
    xored_strings: List[UrsaExpression] = []

    # TODO implement modifier ranges - https://github.com/CERT-Polska/mquery/issues/100
    for xor_key in range(256):
        xored_ascii = xor(text_ascii, bytes([xor_key]))
        xored_wide = bytes(x ^ xor_key for y in text_ascii for x in [y, 0])

        if string.is_ascii:
            xored_strings.append(UrsaExpression.literal(xored_ascii))
        if string.is_wide:
            xored_strings.append(UrsaExpression.literal(xored_wide))

    return UrsaExpression.or_(*xored_strings)


def ursify_string(string: String) -> Optional[UrsaExpression]:
    if string.is_base64 or string.is_base64_wide:
        return None
    elif string.is_xor:
        return ursify_xor_string(string)
    elif string.is_plain:
        return ursify_plain_string(
            string.pure_text,
            is_ascii=string.is_ascii,
            is_wide=string.is_wide,
            is_nocase=string.is_nocase,
        )
    elif string.is_hex:
        value_safe = string.pure_text.decode()
        return ursify_hex(value_safe)
    elif string.is_regexp:
        return ursify_regex_string(cast(Regexp, string))

    return None


class RuleParseEngine:
    def __init__(
        self, strings: Dict[str, String], rules: Dict[str, YaraRuleData]
    ) -> None:
        self.strings = strings
        self.rules = rules

    def and_expr(self, condition: AndExpression) -> Optional[UrsaExpression]:
        left = self.traverse(condition.left_operand)
        right = self.traverse(condition.right_operand)

        if left and right:
            return UrsaExpression.and_(left, right)
        elif not left and not right:
            return None
        else:
            return left or right

    def or_expr(self, condition: OrExpression) -> Optional[UrsaExpression]:
        left = self.traverse(condition.left_operand)
        right = self.traverse(condition.right_operand)

        if left and right:
            return UrsaExpression.or_(left, right)
        else:
            return None

    def pare_expr(
        self, condition: ParenthesesExpression
    ) -> Optional[UrsaExpression]:
        return self.traverse(condition.enclosed_expr)

    def str_expr(
        self, condition: StringExpression
    ) -> Optional[UrsaExpression]:
        return ursify_string(self.strings[condition.id])

    def expand_string_wildcard(
        self, condition: StringWildcardExpression, all_required: bool
    ) -> List[Optional[UrsaExpression]]:
        prefix = condition.text[:-1]
        # Requiring newly recognized anonymous strings in 'all of ($*)'
        # would narrow the existing prefilter for that condition.
        return [
            (
                None
                if all_required and string.identifier == "$"
                else ursify_string(string)
            )
            for string in self.strings.values()
            if string.identifier.startswith(prefix)
        ]

    def expand_set_expression(
        self, children: SetExpression, all_required: bool
    ) -> List[Optional[UrsaExpression]]:
        parsed_elements: List[Optional[UrsaExpression]] = []
        for e in children.elements:
            if type(e) is StringWildcardExpression:
                parsed_elements += self.expand_string_wildcard(e, all_required)
            elif type(e) is StringExpression:
                parsed_elements.append(self.str_expr(e))
            else:
                raise RuntimeError(f"Unknown set expression: {type(e)}")

        return parsed_elements

    def of_expr(self, condition: OfExpression) -> Optional[UrsaExpression]:
        children = condition.iterable
        all_required = type(condition.variable) is AllExpression

        if type(children) is SetExpression:
            all_elements = self.expand_set_expression(children, all_required)
        elif type(children) is ThemExpression:
            all_elements = [ursify_string(k) for k in self.strings.values()]
        else:
            raise YaraParseError(f"Unsupported of_expr type: {type(children)}")

        parsed_elements = [e for e in all_elements if e is not None]
        unknown_count = len(all_elements) - len(parsed_elements)

        if all_required:
            raw_counter = len(all_elements)
        elif type(condition.variable) is AnyExpression:
            raw_counter = 1
        elif type(condition.variable) is IntLiteralExpression:
            raw_counter = condition.variable.value
        else:
            raise RuntimeError(
                f"Unknown of expression type: {type(condition.variable)}"
            )

        counter = raw_counter - unknown_count

        if counter > 0:
            return UrsaExpression.min_of(counter, *parsed_elements)
        else:
            return None

    def gt_expr(self, condition: GtExpression) -> Optional[UrsaExpression]:
        """From `#a > 3` we can deduce, that #a must occur at least once."""
        bound = condition.right_operand
        if isinstance(bound, IntLiteralExpression) and bound.value >= 0:
            return self.traverse(condition.left_operand)
        return None

    def lt_expr(self, condition: LtExpression) -> Optional[UrsaExpression]:
        """From `3 < #a` we can deduce, that #a must occur at least once."""
        bound = condition.left_operand
        if isinstance(bound, IntLiteralExpression) and bound.value >= 0:
            return self.traverse(condition.right_operand)
        return None

    def ge_expr(self, condition: GeExpression) -> Optional[UrsaExpression]:
        """From `#a >= y` we can deduce, that #a must occur at least once if y>0."""
        if isinstance(condition.right_operand, IntLiteralExpression):
            if condition.right_operand.value > 0:
                return self.traverse(condition.left_operand)
        return None

    def le_expr(self, condition: LeExpression) -> Optional[UrsaExpression]:
        """From `y <= #a` we can deduce, that #a must occur at least once if y>0."""
        if isinstance(condition.left_operand, IntLiteralExpression):
            if condition.left_operand.value > 0:
                return self.traverse(condition.right_operand)
        return None

    def eq_expr(self, condition: EqExpression) -> Optional[UrsaExpression]:
        """From `x == literal` and literal > 0 we can deduce that x must occur."""
        if isinstance(condition.left_operand, IntLiteralExpression):
            if condition.left_operand.value > 0:
                return self.traverse(condition.right_operand)
        if isinstance(condition.right_operand, IntLiteralExpression):
            if condition.right_operand.value > 0:
                return self.traverse(condition.left_operand)
        return None

    def str_count_expr(
        self, condition: StringCountExpression
    ) -> Optional[UrsaExpression]:
        fixed_id = "$" + condition.id[1:]
        return ursify_string(self.strings[fixed_id])

    def int_lit_expr(
        self, condition: IntLiteralExpression
    ) -> Optional[UrsaExpression]:
        # nothing to do here
        return None

    def str_at_expr(
        self, condition: StringAtExpression
    ) -> Optional[UrsaExpression]:
        return ursify_string(self.strings[condition.id])

    def id_expr(self, condition: IdExpression) -> Optional[UrsaExpression]:
        return self.rules[condition.symbol.name].parse()

    def str_in_expr(
        self, condition: StringInRangeExpression
    ) -> Optional[UrsaExpression]:
        return ursify_string(self.strings[condition.id])

    CONDITION_HANDLERS: Dict[type, Callable] = {
        AndExpression: and_expr,
        OrExpression: or_expr,
        ParenthesesExpression: pare_expr,
        StringExpression: str_expr,
        OfExpression: of_expr,
        GtExpression: gt_expr,
        GeExpression: ge_expr,
        LtExpression: lt_expr,
        LeExpression: le_expr,
        EqExpression: eq_expr,
        StringCountExpression: str_count_expr,
        IntLiteralExpression: int_lit_expr,
        StringAtExpression: str_at_expr,
        IdExpression: id_expr,
        StringInRangeExpression: str_in_expr,
    }

    def traverse(self, condition) -> Optional[UrsaExpression]:
        if type(condition) in self.CONDITION_HANDLERS:
            try:
                return self.CONDITION_HANDLERS[type(condition)](
                    self, condition
                )
            except Exception:
                logging.debug(
                    "Could not translate %s", type(condition), exc_info=True
                )
                return None
        else:
            print(f"unsupported expression: {type(condition)}")
            return None


def parse_yara(yara_rule: str) -> List[YaraRuleData]:
    yar = Yaramod()
    raw_rules = yar.parse_string(yara_rule)

    rules: Dict[str, YaraRuleData] = {}

    for raw_rule in raw_rules.rules:
        rule = YaraRuleData(raw_rule, rules)
        rules[rule.name] = rule

    return list(rules.values())


def combine_rules(rules: List[YaraRuleData]) -> UrsaExpression:
    global_expressions: List[UrsaExpression] = []
    public_expressions: List[UrsaExpression] = []
    public_globals: List[UrsaExpression] = []

    for rule in rules:
        if rule.is_global:
            expression = rule.parse()
            global_expressions.append(expression)
            if not rule.is_private:
                public_globals.append(expression)
        elif not rule.is_private:
            public_expressions.append(rule.parse())

    return UrsaExpression.and_(
        UrsaExpression.or_(*public_expressions, *public_globals),
        *global_expressions,
    )


def prefilter_yara(yara_rule: str) -> UrsaExpression:
    """Build the candidate query for a search.

    Anything that goes wrong while translating falls back to an empty literal,
    which selects every file. The API still rejects rules that yaramod can't
    parse at submit time; this only protects searches that got past it.
    """
    try:
        return combine_rules(parse_yara(yara_rule))
    except Exception:
        logging.warning("prefilter failed, scanning every file", exc_info=True)
        return UrsaExpression.literal(b"")


def main() -> None:
    parser = argparse.ArgumentParser(description="Debug the yara parser.")
    parser.add_argument("filename", help=".yar file to parse")
    parser.add_argument(
        "--combine",
        action="store_true",
        help="Combine rules into one expression",
    )

    args = parser.parse_args()

    with open(args.filename, "r") as f:
        data = f.read()

    if args.combine:
        print(prefilter_yara(data).query)
    else:
        for rule in parse_yara(data):
            print(rule.name, rule.parse().query)


if __name__ == "__main__":
    main()
