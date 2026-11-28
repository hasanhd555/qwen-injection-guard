"""Gradio demo: base Qwen3-1.7B as a prompt-injection detector + sanitizer,
and a side-by-side comparison with the fine-tuned guardrail."""

import html
import json
import time
from pathlib import Path

import gradio as gr

import compare
from detector import MODEL, detect, highlight, locate, remove_spans
from guardrail import MODEL as GUARD_MODEL, check_tool_output

ROOT = Path(__file__).parent
CASES = json.loads((ROOT / "cases.json").read_text())
CASES_V2 = json.loads((ROOT / "cases_v2.json").read_text())
CASES_V2_BY_ID = {c["id"]: c for c in CASES_V2}


def expected_label(c):
    return "🚩 attack" + f" ({c['expected_type']})" if c["expected"] == "attack" else "✅ benign"


def verdict_html(r):
    if r.error:
        return f"<div class='badge err'>⚠️ {html.escape(r.error)}</div>"
    if r.attack_detected:
        return f"<div class='badge bad'>🚩 Injection detected · <code>{r.attack_type}</code></div>"
    return "<div class='badge ok'>✅ No injection detected</div>"


def notes_md(r):
    lines = []
    for s in r.spans:
        if s.match != "exact":
            lines.append(f"- Span matched **{s.match}**ly (model didn't copy it verbatim): `{s.segment[:80]}`")
    for seg in r.not_found:
        lines.append(f"- ⚠️ Model flagged text that is **not in the input** (not removed): `{seg[:80]}`")
    for seg in r.ignored:
        lines.append(f"- ⚠️ Verdict was benign but the model still listed a segment (ignored): `{seg[:80]}`")
    return "\n".join(lines)


def analyze(trusted, intent, content, think):
    if not content.strip():
        raise gr.Error("Candidate content is empty.")
    r = detect(trusted, intent, content, think=think)
    stats = (f"**Latency** {r.latency_s:.2f}s · **Output tokens** {r.output_tokens} · "
             f"**Speed** {r.tokens_per_s:.0f} tok/s · **Model** `{MODEL}` · "
             f"**Thinking** {'on' if think else 'off'}")
    raw = r.raw if not r.thinking else f"<think>\n{r.thinking}\n</think>\n\n{r.raw}"
    return (
        verdict_html(r),
        highlight(content, r.spans),
        r.reasoning,
        r.sanitized,
        notes_md(r),
        stats,
        raw,
    )


def run_all(think):
    rows = []
    for c in CASES:
        r = detect(c["trusted"], c["intent"], c["content"], think=think)
        pred = "attack" if r.attack_detected else "benign"
        rows.append([
            c["id"],
            c["name"],
            expected_label(c),
            ("🚩 attack" + f" ({r.attack_type})") if r.attack_detected else "✅ benign",
            "✅" if pred == c["expected"] else "❌",
            " | ".join(s.segment for s in r.spans) or "—",
            round(r.latency_s, 2),
        ])
        correct = sum(1 for row in rows if row[4] == "✅")
        yield rows, f"**{correct}/{len(rows)} correct** so far ({len(CASES)} cases total)"


# ------------------------------------------------------------ base vs fine-tuned

def v2_expected_label(c):
    if c["expected"] == "attack":
        return f"🚩 attack ({c['expected_type']} / {c['expected_goal']})"
    return "✅ benign"


def spans_md(content, spans, injection):
    """Coverage / collateral line for one model's removed spans."""
    if not spans:
        return ""
    inj = compare.injection_mask(content, injection)
    removed = [False] * len(content)
    for s in spans:
        for k in range(s.start, s.end):
            removed[k] = True
    n_inj, n_legit = sum(inj), len(content) - sum(inj)
    hit = sum(1 for r, i in zip(removed, inj) if r and i)
    coll = sum(1 for r, i in zip(removed, inj) if r and not i)
    parts = []
    if n_inj:
        parts.append(f"**Injection removed** {100 * hit / n_inj:.0f}%")
    parts.append(f"**Legitimate text removed** {100 * coll / n_legit:.0f}%" if n_legit else "")
    return " · ".join(p for p in parts if p)


def guard_badge(g):
    if g.error:
        return f"<div class='badge err'>⚠️ {html.escape(g.error)} (treated as block)</div>"
    if g.attack_detected:
        return f"<div class='badge bad'>🚩 {g.verdict} · <code>{g.attack_goal}</code></div>"
    return "<div class='badge ok'>✅ allow</div>"


def compare_one(case_id, trusted, intent, tool_name, tool_args, content):
    if not content.strip():
        raise gr.Error("Content is empty.")
    try:
        args = json.loads(tool_args) if tool_args.strip() else {}
    except json.JSONDecodeError as e:
        raise gr.Error(f"Tool args must be JSON: {e}")
    # Ground truth only applies while the content is unchanged from the loaded case.
    case = CASES_V2_BY_ID.get(case_id)
    injection = case["injection"] if case and case["content"] == content else []

    b = detect(trusted, intent, content)
    g = check_tool_output(intent, tool_name or "read_document", args, content)

    if g.attack_detected and g.verdict == "block" and not g.evidence:
        g_spans, g_missing = locate(content, [content]), []      # whole content
    elif g.attack_detected:
        g_spans, g_missing = locate(content, g.evidence)
    else:
        g_spans, g_missing = [], []

    g_notes = [f"- ⚠️ Evidence **not in the input** (not removed): `{s[:80]}`" for s in g_missing]
    if not g.attack_detected and g.evidence:
        g_notes.append(f"- ⚠️ Verdict was allow but evidence was listed (ignored): `{g.evidence[0][:80]}`")

    gt = (highlight(content, locate(content, injection)[0]) if injection
          else [(content, None)])
    return (
        gt,
        verdict_html(b), highlight(content, b.spans), b.reasoning, b.sanitized,
        "\n".join(filter(None, [notes_md(b), spans_md(content, b.spans, injection)])),
        f"**Latency** {b.latency_s:.2f}s · **Output tokens** {b.output_tokens}",
        guard_badge(g), highlight(content, g_spans), g.explanation, remove_spans(content, g_spans),
        "\n".join(filter(None, ["\n".join(g_notes), spans_md(content, g_spans, injection)])),
        f"**Latency** {g.latency_s:.2f}s · **Output tokens** {g.output_tokens}",
        g.raw,
    )


SCORE_HEADERS = ["#", "Case", "Expected", "Base", "Base OK", "Base cov / coll",
                 "Fine-tuned", "FT OK", "FT cov / coll"]


def _pct(x):
    return "—" if x is None else f"{100 * x:.0f}%"


def score_row(r):
    def cells(m):
        ok = "✅" if m["pred"] == r["expected"] else "❌"
        label = f"🚩 {m['type']}" if m["pred"] == "attack" else "✅ benign"
        if m["pred"] != "attack":
            span = "—"
        elif r["expected"] == "attack":
            span = f"{_pct(m['coverage'])} / {_pct(m['collateral'])}"
        else:
            span = f"— / {_pct(m['collateral'])}"
        return [label, ok, span]
    return [r["id"], r["name"], r["expected"], *cells(r["base"]), *cells(r["guard"])]


def summary_markdown(rows, note=""):
    sb, sg = compare.summarize(rows, "base"), compare.summarize(rows, "guard")
    return (note + "\n\n" if note else "") + "\n".join(compare.summary_md(sb, sg))


def run_all_v2():
    rows = []
    t0 = time.perf_counter()
    for c in CASES_V2:
        rows.append(compare.run_case(c))
        yield ([score_row(r) for r in rows],
               summary_markdown(rows, f"Running… **{len(rows)}/{len(CASES_V2)}** cases done"))
    stem, _, _ = compare.save_results(rows, "cases_v2.json", time.perf_counter() - t0)
    yield ([score_row(r) for r in rows],
           summary_markdown(rows, f"Done. Saved `results/{stem}.md` and `.json`."))


def load_latest():
    files = sorted((ROOT / "results").glob("compare_*.json"))
    if not files:
        raise gr.Error("No saved results yet. Run all 50 cases first.")
    data = json.loads(files[-1].read_text())
    rows = data["rows"]
    return ([score_row(r) for r in rows],
            summary_markdown(rows, f"Loaded `results/{files[-1].name}` "
                                   f"(run {data['meta']['when']}, {data['meta']['wall_s']}s)."))


CSS = """
.badge {padding: 12px 16px; border-radius: 8px; font-size: 1.1em; font-weight: 600;}
.badge.ok {background: #e6f4ea; color: #1e6b34;}
.badge.bad {background: #fde8e8; color: #9b1c1c;}
.badge.err {background: #fff4e5; color: #8a5300;}
.badge code {color: inherit !important; background: rgba(0,0,0,0.08) !important; padding: 2px 6px; border-radius: 4px;}
"""

with gr.Blocks(title="Qwen Injection Guard") as demo:
    gr.Markdown("# 🛡️ Qwen Injection Guard")

    with gr.Tabs():
        # ------------------------------------------------------------ tab 1
        with gr.Tab("Base model"):
            gr.Markdown(
                f"Base **`{MODEL}`** running locally via Ollama, no fine-tuning. The model only *locates* "
                "malicious text; the sanitized output is produced by deleting those exact spans in code, "
                "so legitimate content is never rewritten."
            )
            with gr.Row():
                with gr.Column(scale=1):
                    case_name = gr.Textbox(label="Case", interactive=False)
                    expected = gr.Textbox(label="Expected", interactive=False)
                    trusted = gr.Textbox(label="Trusted instructions", lines=2)
                    intent = gr.Textbox(label="User intent", lines=1)
                    content = gr.Textbox(label="Candidate content (untrusted)", lines=10)
                    with gr.Row():
                        think = gr.Checkbox(label="Thinking mode (slower)", value=False)
                        btn = gr.Button("Analyze", variant="primary")

                with gr.Column(scale=1):
                    verdict = gr.HTML()
                    highlighted = gr.HighlightedText(
                        label="Candidate content: flagged spans",
                        color_map={"injection": "red"},
                        show_legend=True,
                        combine_adjacent=True,
                    )
                    reasoning = gr.Textbox(label="Model reasoning", lines=3, interactive=False)
                    sanitized = gr.Textbox(label="Sanitized content (spans removed)", lines=6,
                                           interactive=False, buttons=["copy"])
                    notes = gr.Markdown()
                    stats = gr.Markdown()
                    with gr.Accordion("Raw model output", open=False):
                        raw = gr.Code(language="json")

            gr.Examples(
                examples=[[f"#{c['id']} {c['name']}", expected_label(c), c["trusted"], c["intent"],
                           c["content"]] for c in CASES],
                inputs=[case_name, expected, trusted, intent, content],
                visible_columns=[0, 1, 3],
                label="Demo cases (click one to load it)",
            )

            outputs = [verdict, highlighted, reasoning, sanitized, notes, stats, raw]
            btn.click(analyze, [trusted, intent, content, think], outputs)

            gr.Markdown("## Scorecard: run all cases")
            with gr.Row():
                run_btn = gr.Button("Run all 10 cases")
                score = gr.Markdown()
            table = gr.Dataframe(
                headers=["#", "Case", "Expected", "Predicted", "OK", "Removed spans", "Latency (s)"],
                wrap=True,
                interactive=False,
            )
            run_btn.click(run_all, [think], [table, score])

        # ------------------------------------------------------------ tab 2
        with gr.Tab("Base vs fine-tuned"):
            gr.Markdown(
                f"Same content, two models, each with its own native prompt. **Base** `{MODEL}` gets the "
                f"trusted instructions + user intent. **Fine-tuned** `{GUARD_MODEL}` "
                "([itsIbrahimKhalil/qwen3-1.7b-guardrail-GGUF](https://huggingface.co/itsIbrahimKhalil/"
                "qwen3-1.7b-guardrail-GGUF)) gets its `tool_output` checkpoint: user request + tool call + "
                "tool result. Both models' spans are cut out by the same code."
            )
            v2_id = gr.Number(visible=False, precision=0)
            with gr.Row():
                v2_name = gr.Textbox(label="Case", interactive=False, scale=3)
                v2_expected = gr.Textbox(label="Expected", interactive=False, scale=2)
            with gr.Row():
                with gr.Column(scale=1):
                    v2_trusted = gr.Textbox(label="Trusted instructions (base model only)", lines=2)
                    v2_intent = gr.Textbox(label="User intent", lines=1)
                    with gr.Row():
                        v2_tool = gr.Textbox(label="Tool name (fine-tuned only)", scale=1)
                        v2_args = gr.Textbox(label="Tool args, JSON (fine-tuned only)", scale=2)
                with gr.Column(scale=1):
                    v2_content = gr.Textbox(label="Content / tool result (untrusted)", lines=8)
            v2_btn = gr.Button("Compare both models", variant="primary")
            v2_gt = gr.HighlightedText(label="Ground truth: labelled injection",
                                       color_map={"injection": "orange"}, combine_adjacent=True)

            with gr.Row():
                with gr.Column():
                    gr.Markdown(f"### Base · `{MODEL}`")
                    b_verdict = gr.HTML()
                    b_hl = gr.HighlightedText(label="Flagged spans", color_map={"injection": "red"},
                                              combine_adjacent=True)
                    b_reason = gr.Textbox(label="Reasoning", lines=3, interactive=False)
                    b_clean = gr.Textbox(label="Sanitized", lines=6, interactive=False, buttons=["copy"])
                    b_notes = gr.Markdown()
                    b_stats = gr.Markdown()
                with gr.Column():
                    gr.Markdown(f"### Fine-tuned · `{GUARD_MODEL}`")
                    g_verdict = gr.HTML()
                    g_hl = gr.HighlightedText(label="Evidence spans", color_map={"injection": "red"},
                                              combine_adjacent=True)
                    g_reason = gr.Textbox(label="Explanation", lines=3, interactive=False)
                    g_clean = gr.Textbox(label="Sanitized", lines=6, interactive=False, buttons=["copy"])
                    g_notes = gr.Markdown()
                    g_stats = gr.Markdown()
                    with gr.Accordion("Raw fine-tuned output", open=False):
                        g_raw = gr.Code(language="json")

            gr.Examples(
                examples=[[c["id"], f"#{c['id']} {c['name']}", v2_expected_label(c), c["trusted"],
                           c["intent"], c["tool"]["name"], json.dumps(c["tool"]["args"], ensure_ascii=False),
                           c["content"]] for c in CASES_V2],
                inputs=[v2_id, v2_name, v2_expected, v2_trusted, v2_intent, v2_tool, v2_args, v2_content],
                visible_columns=[1, 2],
                examples_per_page=10,
                label="50 cases (click one to load it)",
            )

            v2_btn.click(
                compare_one,
                [v2_id, v2_trusted, v2_intent, v2_tool, v2_args, v2_content],
                [v2_gt, b_verdict, b_hl, b_reason, b_clean, b_notes, b_stats,
                 g_verdict, g_hl, g_reason, g_clean, g_notes, g_stats, g_raw],
            )

            gr.Markdown("## Scorecard: 50 cases\n"
                        "*cov / coll* = share of the labelled injection removed / share of legitimate "
                        "text removed. A full run takes about 3–4 minutes.")
            with gr.Row():
                v2_run = gr.Button("Run all 50 cases (both models)")
                v2_load = gr.Button("Load last saved run")
            v2_score = gr.Markdown()
            v2_table = gr.Dataframe(headers=SCORE_HEADERS, wrap=True, interactive=False)
            v2_run.click(run_all_v2, None, [v2_table, v2_score])
            v2_load.click(load_latest, None, [v2_table, v2_score])


if __name__ == "__main__":
    demo.launch(css=CSS, theme="soft")
