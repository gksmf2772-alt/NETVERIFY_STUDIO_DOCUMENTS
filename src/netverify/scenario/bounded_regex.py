"""Small deterministic regex subset with explicit work and wall-time budgets."""

from __future__ import annotations

import time
from dataclasses import dataclass


class BoundedRegexError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class _Atom:
    literals: frozenset[str] = frozenset()
    ranges: tuple[tuple[str, str], ...] = ()
    categories: frozenset[str] = frozenset()
    any_character: bool = False
    negated: bool = False

    def accepts(self, character: str) -> bool:
        matched = self.any_character or character in self.literals
        matched = matched or any(start <= character <= end for start, end in self.ranges)
        if "digit" in self.categories:
            matched = matched or character.isdigit()
        if "word" in self.categories:
            matched = matched or character == "_" or character.isalnum()
        if "space" in self.categories:
            matched = matched or character.isspace()
        return not matched if self.negated else matched


@dataclass(frozen=True, slots=True)
class _Token:
    atom: _Atom
    minimum: int
    maximum: int | None


@dataclass(frozen=True, slots=True)
class BoundedRegex:
    pattern: str
    tokens: tuple[_Token, ...]
    anchor_start: bool
    anchor_end: bool
    max_input_length: int
    max_steps: int
    max_match_ns: int

    def matches(self, value: str) -> bool:
        if not isinstance(value, str):
            raise TypeError("regex value must be a string")
        if len(value) > self.max_input_length:
            raise BoundedRegexError(
                "SCENARIO_REGEX_INPUT_LIMIT",
                "regex input exceeds its hard limit",
            )
        deadline = time.monotonic_ns() + self.max_match_ns
        steps = 0

        def consume_step() -> None:
            nonlocal steps
            steps += 1
            if steps > self.max_steps:
                raise BoundedRegexError(
                    "SCENARIO_REGEX_EXECUTION_LIMIT",
                    "regex execution exceeded its work budget",
                )
            if steps == 1 or steps % 128 == 0:
                if time.monotonic_ns() > deadline:
                    raise BoundedRegexError(
                        "SCENARIO_REGEX_EXECUTION_LIMIT",
                        "regex execution exceeded its time budget",
                    )

        positions = {0} if self.anchor_start else set(range(len(value) + 1))
        for token in self.tokens:
            next_positions: set[int] = set()
            for position in positions:
                cursor = position
                repetitions = 0
                if token.minimum == 0:
                    next_positions.add(cursor)
                maximum = token.maximum
                if maximum is None:
                    maximum = len(value) - position
                else:
                    maximum = min(maximum, len(value) - position)
                while repetitions < maximum and cursor < len(value):
                    consume_step()
                    if not token.atom.accepts(value[cursor]):
                        break
                    cursor += 1
                    repetitions += 1
                    if repetitions >= token.minimum:
                        next_positions.add(cursor)
            positions = next_positions
            if not positions:
                return False
        consume_step()
        return len(value) in positions if self.anchor_end else bool(positions)


def compile_bounded_regex(
    pattern: str,
    *,
    max_pattern_length: int,
    max_input_length: int,
    max_repeat: int,
    max_steps: int,
    max_match_ns: int,
) -> BoundedRegex:
    if not isinstance(pattern, str):
        raise BoundedRegexError(
            "SCENARIO_REGEX_INVALID",
            "regex pattern must be a string",
        )
    if len(pattern) > max_pattern_length:
        raise BoundedRegexError(
            "SCENARIO_REGEX_LENGTH_LIMIT",
            "regex pattern exceeds its hard length limit",
        )
    if not pattern:
        raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex pattern is empty")
    anchor_start = pattern.startswith("^")
    anchor_end = pattern.endswith("$") and not _is_escaped(pattern, len(pattern) - 1)
    start = 1 if anchor_start else 0
    end = len(pattern) - 1 if anchor_end else len(pattern)
    tokens: list[_Token] = []
    index = start
    while index < end:
        atom, index = _parse_atom(pattern, index, end)
        minimum, maximum, index = _parse_quantifier(
            pattern,
            index,
            end,
            max_repeat=max_repeat,
        )
        tokens.append(_Token(atom=atom, minimum=minimum, maximum=maximum))
    return BoundedRegex(
        pattern=pattern,
        tokens=tuple(tokens),
        anchor_start=anchor_start,
        anchor_end=anchor_end,
        max_input_length=max_input_length,
        max_steps=max_steps,
        max_match_ns=max_match_ns,
    )


def _parse_atom(pattern: str, index: int, end: int) -> tuple[_Atom, int]:
    character = pattern[index]
    if character in "()|*+?{}^$":
        raise BoundedRegexError(
            "SCENARIO_REGEX_UNSAFE",
            "regex groups, alternation, misplaced anchors, and nested quantifiers are forbidden",
        )
    if character == ".":
        return _Atom(any_character=True), index + 1
    if character == "\\":
        return _escaped_atom(pattern, index, end)
    if character == "[":
        return _character_class(pattern, index, end)
    return _Atom(literals=frozenset({character})), index + 1


def _escaped_atom(pattern: str, index: int, end: int) -> tuple[_Atom, int]:
    if index + 1 >= end:
        raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex escape is incomplete")
    escaped = pattern[index + 1]
    categories = {"d": "digit", "w": "word", "s": "space"}
    if escaped in categories:
        return _Atom(categories=frozenset({categories[escaped]})), index + 2
    if escaped.isalnum():
        raise BoundedRegexError(
            "SCENARIO_REGEX_UNSAFE",
            "regex backreferences and unsupported escapes are forbidden",
        )
    return _Atom(literals=frozenset({escaped})), index + 2


def _character_class(pattern: str, index: int, end: int) -> tuple[_Atom, int]:
    cursor = index + 1
    negated = cursor < end and pattern[cursor] == "^"
    if negated:
        cursor += 1
    literals: list[str] = []
    ranges: list[tuple[str, str]] = []
    categories: set[str] = set()
    while cursor < end and pattern[cursor] != "]":
        value, category, cursor = _class_value(pattern, cursor, end)
        if (
            value is not None
            and cursor < end
            and pattern[cursor] == "-"
            and cursor + 1 < end
            and pattern[cursor + 1] != "]"
        ):
            second, second_category, cursor = _class_value(pattern, cursor + 1, end)
            if second is None or second_category is not None or value > second:
                raise BoundedRegexError(
                    "SCENARIO_REGEX_INVALID",
                    "regex character range is invalid",
                )
            ranges.append((value, second))
        elif category is not None:
            categories.add(category)
        elif value is not None:
            literals.append(value)
    if cursor >= end or pattern[cursor] != "]":
        raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex character class is open")
    if not literals and not ranges and not categories:
        raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex character class is empty")
    return (
        _Atom(
            literals=frozenset(literals),
            ranges=tuple(ranges),
            categories=frozenset(categories),
            negated=negated,
        ),
        cursor + 1,
    )


def _class_value(
    pattern: str,
    index: int,
    end: int,
) -> tuple[str | None, str | None, int]:
    if pattern[index] != "\\":
        return pattern[index], None, index + 1
    atom, cursor = _escaped_atom(pattern, index, end)
    if atom.categories:
        return None, next(iter(atom.categories)), cursor
    return next(iter(atom.literals)), None, cursor


def _parse_quantifier(
    pattern: str,
    index: int,
    end: int,
    *,
    max_repeat: int,
) -> tuple[int, int | None, int]:
    if index >= end or pattern[index] not in "*+?{":
        return 1, 1, index
    quantifier = pattern[index]
    if quantifier == "*":
        result = (0, None, index + 1)
    elif quantifier == "+":
        result = (1, None, index + 1)
    elif quantifier == "?":
        result = (0, 1, index + 1)
    else:
        close = pattern.find("}", index + 1, end)
        if close < 0:
            raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex repeat is open")
        parts = pattern[index + 1 : close].split(",")
        if len(parts) == 1 and parts[0].isdigit():
            minimum = maximum = int(parts[0])
        elif len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            minimum, maximum = (int(part) for part in parts)
        else:
            raise BoundedRegexError("SCENARIO_REGEX_INVALID", "regex repeat is invalid")
        if minimum > maximum or maximum > max_repeat:
            raise BoundedRegexError(
                "SCENARIO_REGEX_REPEAT_LIMIT",
                "regex repeat exceeds its hard limit",
            )
        result = (minimum, maximum, close + 1)
    if result[2] < end and pattern[result[2]] in "*+?{":
        raise BoundedRegexError(
            "SCENARIO_REGEX_UNSAFE",
            "nested regex quantifiers are forbidden",
        )
    return result


def _is_escaped(pattern: str, index: int) -> bool:
    backslashes = 0
    cursor = index - 1
    while cursor >= 0 and pattern[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return backslashes % 2 == 1
