import * as assert from "assert";

import { getGenerateFixFailure, isGenerateFixSuccess } from "../../aiFixResult";

suite("aiFixResult", () => {
  test("maps provider_not_configured to actionable warning", () => {
    const failure = getGenerateFixFailure({
      uri: "file:///demo.js",
      rule_id: "SQL_INJECTION",
      error_code: "provider_not_configured",
      error_message: "AI provider is not configured. Set Aegis › AI: Provider and the matching API key.",
    });

    assert.deepStrictEqual(failure, {
      level: "warning",
      message: "Aegis: AI provider is not configured. Set Aegis › AI: Provider and the matching API key.",
      actions: ["Open AI Settings", "View Logs"],
    });
  });

  test("offers retry and logs when the provider is temporarily unavailable", () => {
    const failure = getGenerateFixFailure({
      error_code: "provider_unavailable",
      error_message: "Ollama did not respond.",
    });

    assert.deepStrictEqual(failure, {
      level: "error",
      message: "Aegis: Ollama did not respond.",
      actions: ["Retry", "View Logs"],
    });
  });

  test("offers retry when the LSP request fails", () => {
    const failure = getGenerateFixFailure({
      error_code: "request_failed",
      error_message: "Could not request an AI fix: connection closed",
    });

    assert.deepStrictEqual(failure, {
      level: "error",
      message: "Aegis: Could not request an AI fix: connection closed",
      actions: ["Retry", "View Logs"],
    });
  });

  test("treats missing fixed_code as no applicable fix", () => {
    const failure = getGenerateFixFailure({
      uri: "file:///demo.js",
      rule_id: "XSS_RISK",
      fixed_code: "",
      confidence: 0.52,
      fix_suggestion: "Escape the response output.",
      start_line: 4,
      end_line: 4,
      requires_review: true,
    });

    assert.deepStrictEqual(failure, {
      level: "info",
      message: "Aegis: AI reviewed this finding but did not return a safe replacement.",
      actions: [],
    });
  });

  test("rejects C/C++ disabled and AST-rejected fixes from auto-apply", () => {
    const cppDisabled = getGenerateFixFailure({
      error_code: "cpp_apply_disabled",
      error_message: "C/C++ automatic fix application is disabled.",
      applicable: false,
    });
    assert.strictEqual(cppDisabled?.level, "info");
    assert.deepStrictEqual(cppDisabled?.actions, []);

    const notApplicable = isGenerateFixSuccess({
      uri: "file:///demo.py",
      rule_id: "SQL_INJECTION",
      fixed_code: "cursor.execute(sql, (uid,))",
      confidence: 0.9,
      fix_suggestion: "Use parameters",
      start_line: 3,
      end_line: 3,
      requires_review: false,
      applicable: false,
    });
    assert.strictEqual(notApplicable, false);

    const wholeLineOnly = isGenerateFixSuccess({
      uri: "file:///demo.py",
      rule_id: "SQL_INJECTION",
      fixed_code: "cursor.execute(sql, (uid,))",
      confidence: 0.9,
      fix_suggestion: "Use parameters",
      start_line: 3,
      end_line: 3,
      requires_review: false,
      applicable: true,
    });
    assert.strictEqual(wholeLineOnly, false);

    const astBounded = isGenerateFixSuccess({
      uri: "file:///demo.py",
      rule_id: "SQL_INJECTION",
      fixed_code: "cursor.execute(sql, (uid,))",
      confidence: 0.9,
      fix_suggestion: "Use parameters",
      start_line: 3,
      start_character: 16,
      end_line: 3,
      end_character: 52,
      requires_review: false,
      applicable: true,
    });
    assert.strictEqual(astBounded, true);
  });
});
