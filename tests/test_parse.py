import time

import pytest

from zirh.parse import ParseError, parse_json, parse_yaml, strip_jsonc


def test_on_key_is_not_boolean():
    """OZ-001: YAML 1.2 bool kuralı, on: anahtarı boolean olmaz."""
    doc = parse_yaml("on: push\nyes: no\nflag: true\n")[0]
    assert doc.value == {"on": "push", "yes": "no", "flag": True}


def test_unsafe_tags_are_inert(tmp_path):
    """OZ-001: etiketler çalıştırılmaz, düz değer kalır."""
    marker = tmp_path / "pwned"
    text = f'x: !!python/object/apply:os.system ["touch {marker.as_posix()}"]\n'
    doc = parse_yaml(text)[0]
    assert not marker.exists()
    assert isinstance(doc.value["x"], list)


def test_custom_tags_do_not_crash():
    """OZ-001: özel etiketler ayrıştırmayı bozmaz."""
    doc = parse_yaml("Value: !Ref MyBucket\nList: !GetAZs ''\n")[0]
    assert doc.value["Value"] == "MyBucket"


def test_alias_bomb_is_bounded():
    """OZ-001: alias bombası MAX_NODES ile sınırlanır."""
    bomb = ['a: &a ["x","x","x","x","x","x","x","x","x"]']
    prev = "a"
    for i in range(1, 12):
        name = f"l{i}"
        bomb.append(f"{name}: &{name} [" + ",".join([f"*{prev}"] * 9) + "]")
        prev = name
    t0 = time.perf_counter()
    with pytest.raises(ParseError):
        parse_yaml("\n".join(bomb) + "\n")
    assert time.perf_counter() - t0 < 5


def test_deep_nesting_is_bounded():
    """OZ-001: aşırı derinlik MAX_DEPTH ile reddedilir."""
    with pytest.raises(ParseError):
        parse_yaml("[" * 5000 + "]" * 5000)


def test_line_numbers_yaml():
    """OZ-001: YAML satır numaraları korunur."""
    doc = parse_yaml("a: 1\nb:\n  c:\n    - x\n    - y\n")[0]
    assert doc.line_of(("b", "c", 1)) == 5
    assert doc.line_of(("b",)) == 2


def test_jsonc_comments_and_trailing_commas_keep_lines():
    """OZ-001: JSONC yorum ve sondaki virgül, satırları korur."""
    text = '{\n  // comment\n  "a": "http://x", /* block\n comment */\n  "b": [1, 2,],\n}\n'
    cleaned = strip_jsonc(text)
    assert cleaned.count("\n") == text.count("\n")
    doc = parse_json(text)[0]
    assert doc.value == {"a": "http://x", "b": [1, 2]}
    assert doc.line_of(("b",)) == 5


def test_json_with_tabs_and_escapes():
    """OZ-001: JSON sekme ve kaçış dizileri."""
    doc = parse_json('{\n\t"k": "a\\/b\\u00e9",\n\t"n": 1\n}')[0]
    assert doc.value["k"] == "a/bé"
    assert doc.line_of(("n",)) == 3


def test_invalid_yaml_raises():
    """OZ-001: geçersiz YAML ParseError fırlatır."""
    with pytest.raises(ParseError):
        parse_yaml("a: [1, 2\n")
