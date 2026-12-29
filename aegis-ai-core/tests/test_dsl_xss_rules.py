from pathlib import Path

from src.analysis.dsl.dsl_engine import load_rules_from_directory, match_source
from src.analysis.dsl.rule_schema import DslRule

DSL_RULES_DIR = Path("src/analysis/rules/dsl")


def _load_javascript_xss_rule(rule_id: str) -> DslRule:
    rules = [
        rule
        for rule in load_rules_from_directory(DSL_RULES_DIR)
        if rule.language == "javascript" and rule.id == rule_id
    ]
    assert len(rules) == 1
    return rules[0]


def _javascript_innerhtml_findings(source: str) -> list[dict]:
    rule = _load_javascript_xss_rule("dsl.javascript.xss-innerhtml")
    return match_source(rule, source, Path("src/app/web.js"))


def _javascript_response_send_findings(source: str) -> list[dict]:
    rule = _load_javascript_xss_rule("dsl.javascript.xss-response-send")
    return match_source(rule, source, Path("src/app/server.js"))


def test_javascript_innerhtml_dsl_skips_untainted_object_property() -> None:
    findings = _javascript_innerhtml_findings(
        """
function solveSum(obj) {
    document.getElementById("answer").innerHTML = obj["answer"];
}
"""
    )

    assert findings == []


def test_javascript_innerhtml_dsl_keeps_direct_request_source() -> None:
    findings = _javascript_innerhtml_findings(
        """
function render(req) {
    document.getElementById("answer").innerHTML = req.query.answer;
}
"""
    )

    assert any(finding.get("type") == "XSS_RISK" for finding in findings)


def test_javascript_response_send_dsl_skips_safe_template_variable() -> None:
    findings = _javascript_response_send_findings(
        """
function showProfile(res, profile) {
    const html = renderProfile(profile);
    res.send(html);
    res.write(html);
}
"""
    )

    assert findings == []


def test_javascript_response_send_dsl_keeps_direct_request_source() -> None:
    findings = _javascript_response_send_findings(
        """
function showProfile(req, res) {
    res.send(req.query.name);
    res.write(request.body.html);
}
"""
    )

    xss_lines = {finding.get("line") for finding in findings if finding.get("type") == "XSS_RISK"}
    assert xss_lines == {3, 4}


def _load_python_marksafe_rule() -> DslRule:
    rules = [
        rule
        for rule in load_rules_from_directory(DSL_RULES_DIR)
        if rule.language == "python" and rule.id == "dsl.python.xss-marksafe"
    ]
    assert len(rules) == 1
    return rules[0]


def test_wp10a_python_marksafe_dsl_skips_internal_variables_defs_and_escaped_input() -> None:
    """WP10a: dsl.python.xss-marksafe must not flag def mark_safe, internal variables, or escaped input."""
    rule = _load_python_marksafe_rule()
    safe_source = (
        "def mark_safe(s):\n"
        "    return s\n\n"
        "def render_widget(self, contents, value):\n"
        "    a = mark_safe(contents)\n"
        "    b = mark_safe(self.field.errors.as_ul())\n"
        "    c = mark_safe(value)\n"
        "    d = mark_safe(escape(request.GET['name']))\n"
        "    e = mark_safe(html.escape(request.POST['bio']))\n"
        "    return a, b, c, d, e\n"
    )
    findings = match_source(rule, safe_source, Path("django/forms/boundfield.py"))
    assert findings == [], f"Expected 0 FPs for internal/escaped mark_safe calls, got: {findings}"


def test_wp10a_python_marksafe_dsl_keeps_direct_user_input() -> None:
    """WP10a: dsl.python.xss-marksafe must still detect direct user-controlled inputs."""
    rule = _load_python_marksafe_rule()
    vuln_source = (
        "def view(request, user_input):\n"
        "    a = mark_safe(request.GET['name'])\n"
        "    b = mark_safe(request.POST['bio'])\n"
        "    c = mark_safe(user_input)\n"
        "    d = mark_safe(format_html(request.GET['html'],request.GET['name']))\n"
        '    e = mark_safe(escape(request.GET["very_long_parameter_name_0123456789_abcdef"])+request.GET["suffix"])\n'
        "    return a, b, c, d, e\n"
    )
    findings = match_source(rule, vuln_source, Path("app/views.py"))
    xss_lines = {f.get("line") for f in findings if f.get("type") == "XSS_RISK"}
    assert xss_lines == {2, 3, 4, 5, 6}, f"Expected detections on lines 2..6, got: {findings}"
