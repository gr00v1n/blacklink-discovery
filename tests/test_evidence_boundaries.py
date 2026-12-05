import json
from dataclasses import asdict

import pytest

from blacklink_discovery.evidence import build_evidence
from blacklink_discovery.extract import OriginalSpans, extract
from blacklink_discovery.review_plan import context_parts


def evidence(text, host, kind="js"):
    mention = next(m for m in extract(text, kind) if m.host == host)
    return build_evidence(asdict(mention), text, kind)


@pytest.mark.parametrize(
    "scope",
    [
        "switch(x){case 0: let p={}; /* `p.name` */}",
        "function* g(p){/* `p.name` */}",
        "const C=class p{/* `p.name` */};",
    ],
)
def test_documentation_does_not_escape_unsupported_scope(scope):
    package = evidence(f"function f(p){{{scope} return p.name;}}", "p.name")
    assert not any(link["rel"] == "parameter_binding" for link in package["links"])


@pytest.mark.parametrize("rhs", ['("series.bar", "x")', 'lookup("series.bar")'])
def test_nested_rhs_literal_does_not_define_constructor_type(rhs):
    package = evidence(f"function C(){{}} C.type={rhs};", "series.bar")
    assert not any(link["rel"] == "defines_type" for link in package["links"])


def test_escaped_surrogate_does_not_abort_later_domain_extraction():
    code = r"""const x='<a :x="\uD800"></a>';const y="https://example.com";"""
    assert any(m.host == "example.com" for m in extract(code, "js"))


@pytest.mark.parametrize("field", ["sources", "sourceRoot"])
def test_invalid_module_path_keeps_serializable_occurrence(field):
    doc = {"sources": ["a.js"], "sourcesContent": ["f('main.py')"]}
    doc[field] = ["\ud800"] if field == "sources" else "\ud800"
    package = evidence(json.dumps(doc), "main.py", "json")
    json.dumps(package, ensure_ascii=False).encode("utf-8")
    assert package["proof_status"] == "unresolved"


def test_unicode_parameter_binding_matches_source_map_and_source():
    code = "function f(参数){/* `参数.name` */return 参数.name;}"
    direct = evidence(code, "xn--8nr642b.name")
    mapped = evidence(
        json.dumps({"sources": ["a.js"], "sourcesContent": [code]}), "xn--8nr642b.name", "json"
    )
    assert direct["proof_status"] == mapped["proof_status"] == "verified"


def test_comment_in_network_call_keeps_typed_function_proof():
    code = 'fetch(\n// function f(p:T):void {\n// p.name=1;\n// }\n"x");'
    package = evidence(code, "p.name")
    assert "typed_function_declaration" in {fragment["role"] for fragment in package["fragments"]}


def test_damaged_comment_does_not_attach_member_diagnostic_to_url():
    code = '// function f(x:T) {\n// p.name=;\n// const u="https://example.com";\n// }'
    package = evidence(code, "example.com")
    assert not any(link["rel"] == "comment_code" for link in package["links"])


def test_mapping_boundaries_are_finite_and_sequences_end():
    spans = OriginalSpans(10, 2)
    assert list(spans) == [(10, 11), (11, 12)]
    assert spans[-1] == (11, 12)
    with pytest.raises(IndexError):
        spans[2]
    with pytest.raises(IndexError):
        spans[-3]
    text = json.dumps({"sourcesContent": ["f('main.py')"]})
    assert context_parts({"host": "main.py", "source": "JS_STRING", "start": 20, "end": 21}, text)


@pytest.mark.parametrize(
    "value", ['("options.me","x")', 'lookup("options.me")', "(/* options.me */0)"]
)
def test_table_value_requires_direct_literal(value):
    package = evidence(f"var t={{k:{value}}};t[i];", "options.me")
    assert not any(link["rel"] == "value_of" for link in package["links"])


def test_callback_body_keeps_table_evidence_instead_of_network_argument():
    package = evidence('fetch(function(){var t={k:"options.me"};return t[i];});', "options.me")
    assert any(link["rel"] == "value_of" for link in package["links"])
    assert not any(link["rel"] == "call_argument" for link in package["links"])


def test_direct_network_argument_keeps_call_evidence():
    package = evidence('fetch(("https://example.com"));', "example.com")
    assert any(link["rel"] == "call_argument" for link in package["links"])


@pytest.mark.parametrize("assignment", ["1", ""])
def test_comment_code_role_precedes_outer_parameter_documentation(assignment):
    code = f"function f(p){{\n// function g(p:T):void {{\n// p.name={assignment};\n// }}\nreturn p.name;}}"
    package = evidence(code, "p.name")
    assert not any(link["rel"] == "parameter_binding" for link in package["links"])
    if assignment:
        assert "typed_function_declaration" in {
            fragment["role"] for fragment in package["fragments"]
        }
    else:
        assert package["proof_status"] == "unresolved"
        assert any(link["rel"] == "comment_code" for link in package["links"])


def test_explicit_url_is_not_parameter_documentation():
    package = evidence("function f(p){/* https://p.name/ */return p.name;}", "p.name")
    assert not any(link["rel"] == "parameter_binding" for link in package["links"])


def test_typed_comment_literal_is_not_outer_parameter_documentation():
    code = 'function f(p){\n// function g(x:T):void {\n// const s="p.name";\n// }\nreturn p.name;}'
    package = evidence(code, "p.name")
    assert not any(link["rel"] == "parameter_binding" for link in package["links"])


def test_damaged_read_statement_cannot_prove_parameter_documentation():
    package = evidence("function f(p){/* `p.name` */return p.name + ;}", "p.name")
    assert package["proof_status"] == "unresolved"


def test_line_comment_delimiter_is_not_protocol_relative_url():
    package = evidence("function f(p){\n//p.name\nreturn p.name;}", "p.name")
    assert package["proof_status"] == "verified"


def test_url_userinfo_does_not_become_parameter_documentation():
    package = evidence("function f(p){/* https://user@p.name/ */return p.name;}", "p.name")
    assert not any(link["rel"] == "parameter_binding" for link in package["links"])


@pytest.mark.parametrize("target", ["inner", "outer"])
@pytest.mark.parametrize(
    "pattern", ["({NAME}={NAME:{}});", "({NAME={}}={});", "({x:{NAME={}}}={x:{}});"]
)
def test_iife_shorthand_destructuring_write_breaks_value_identity(target, pattern):
    inner_write = pattern.replace("NAME", "C") if target == "inner" else ""
    outer_write = pattern.replace("NAME", "O") if target == "outer" else ""
    code = f"var O=(function(){{function C(){{}}C.type='series.bar';{inner_write}return C;}})();{outer_write}reg(O);"
    package = evidence(code, "series.bar")
    assert not any(
        link["status"] == "verified"
        and link["rel"] in {"returned_by_iife", "binds_iife_return", "registered_by_call_argument"}
        for link in package["links"]
    )
    assert any(
        link["reason"] == f"unsafe_{target}_binding_write" and link["status"] == "unresolved"
        for link in package["links"]
    )


def test_iife_destructuring_default_rhs_is_a_read_not_binding_write():
    code = (
        "var O=(function(){function C(){}C.type='series.bar';let x;({x=C}={});return C;})();reg(O);"
    )
    package = evidence(code, "series.bar")
    assert any(
        link["rel"] == "returned_by_iife" and link["status"] == "verified"
        for link in package["links"]
    )
