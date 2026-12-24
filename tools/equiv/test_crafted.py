"""A case can only show a lost match if YARA-X does match it."""

import crafted
from check import compile_yx, matching


def test_every_rule_on_a_named_value_is_true():
    missed = [
        rule
        for _, _, rule, data in crafted.named_cases() + crafted.fact_cases()
        if "r" not in matching(compile_yx(rule), data)
    ]
    assert not missed
