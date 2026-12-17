import pytest

from zirh.query import QueryError, parse_query, select

DATA = {"jobs": {"a": {"steps": [{"uses": "x@1"}, {"run": "echo"}]},
                 "b": {"steps": [{"uses": "y@2"}]}},
        "chat.tools.autoApprove": True,
        "deep": {"k": {"securityContext": {"privileged": True}}}}


def vals(q):
    return [v for _, v in select(DATA, parse_query(q))]


def test_wildcards():
    """OZ-002: tek seviye joker (*)."""
    assert vals("jobs.*.steps.*.uses") == ["x@1", "y@2"]


def test_recursive():
    """OZ-002: herhangi derinlik (**)."""
    assert vals("**.securityContext.privileged") == [True]
    assert vals("**.uses") == ["x@1", "y@2"]


def test_alternatives_and_index():
    """OZ-002: alternatif anahtar (a|b) ve liste indeksi."""
    assert vals("jobs.a|b.steps.0.uses") == ["x@1", "y@2"]


def test_backticks():
    """OZ-002: backtick ile noktalı anahtar."""
    assert vals("`chat.tools.autoApprove`") == [True]


def test_root():
    """OZ-002: boş sorgu kökü döndürür."""
    assert vals("") == [DATA]


def test_bad_query():
    """OZ-002: hatalı sorgu QueryError fırlatır."""
    with pytest.raises(QueryError):
        parse_query("a..b")
    with pytest.raises(QueryError):
        parse_query("`a")
