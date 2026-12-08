#!/usr/bin/env python3
"""Build paper.md, paper-acm.tex and paper-acm.pdf from paper.template.md plus the
latest evaluation results and the rule catalog (so numbers cannot drift)."""
import datetime, json, re, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO / "src"))
import iotbom_sentinel as S  # noqa: E402

res = json.loads((REPO / "benchmark/evaluation-results.json").read_text())
mut = res["mutation"]
n_tests = unittest.defaultTestLoader.discover(str(REPO / "tests")).countTestCases()
loc = len((REPO / "src/iotbom_sentinel.py").read_text().splitlines())

FAMILY_OF = lambda n: ("Artifact verification" if n.startswith("verify_") else "CBOM" if n.startswith("cbom_") else "AI-BOM" if n.startswith("aibom_")
                       else "VEX" if n.startswith("vex_") else "Crypto keyword heuristics" if "crypto_keyword" in n
                       else "Checksums" if n in {"truncate_hash", "md5_hash", "placeholder_hash", "drop_hashes"}
                       else "Document and graph" if n in {"duplicate_ref", "dangling_dependency", "orphan_component", "drop_timestamp", "drop_serial", "drop_author"}
                       else "Component identity and metadata")
fam = {}
for name, v in mut["operators"].items():
    f = fam.setdefault(FAMILY_OF(name), {"ops": 0, "mutants": 0, "detected": 0, "collateral": 0})
    f["ops"] += 1; f["mutants"] += v["mutants"]; f["detected"] += v["detected"]; f["collateral"] += v["collateral_mutants"]
FAM_ORDER = ["Component identity and metadata", "Checksums", "Document and graph", "Crypto keyword heuristics", "CBOM", "AI-BOM", "VEX", "Artifact verification"]

RULE_FAMILIES = [
    ("Document and graph", lambda c: c in {"document", "graph"}, "format marker, spec version, serial, timestamp, author/tool; malformed entries; dangling and duplicate references; orphan components"),
    ("Component", lambda c: c == "component", "name, pinned version, duplicates, purl shape, license, supplier, checksum shape, legacy and placeholder digests"),
    ("Crypto heuristics", lambda c: c == "crypto-heuristic", "keyword indicators on ordinary components (low confidence)"),
    ("CBOM", lambda c: c == "cbom", "weak algorithms, quantum-vulnerable public-key note, deprecated TLS/SSL, expired certificates, incomplete assets"),
    ("AI-BOM", lambda c: c == "aibom", "model card, model checksum, training-data references, dataset provenance"),
    ("VEX", lambda c: c == "vex", "dangling affects-refs, unjustified not-affected"),
    ("Verification", lambda c: c == "verification", "tampered, missing, undeclared artifacts; path escape"),
    ("Profile, advisory, input", lambda c: c in {"profile", "advisory", "input"}, "NTIA minimum elements; local advisory match; unreadable input; internal error"),
]
def rule_rows():
    rows = []
    for name, pred, desc in RULE_FAMILIES:
        ids = sorted(r for r, (sev, cat, t) in S.RULES.items() if pred(cat))
        short = ids[0] if len(ids) == 1 else f"{ids[0]} ... {ids[-1]}"
        rows.append((name, short, str(len(ids)), desc))
    return rows

def md_table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)

def tex_esc(t): return t.replace("&", r"\&").replace("%", r"\%").replace("_", r"\_").replace("#", r"\#")
def tex_table(head, rows, spec, star=False, caption="", label=""):
    env = "table*" if star else "table"
    extra = "" if star else "\\footnotesize\\setlength{\\tabcolsep}{3pt}\n"
    body = " \\\\\n".join(" & ".join(tex_esc(c) for c in r) for r in rows)
    return (f"\\begin{{{env}}}[t]\n\\small\n{extra}\\caption{{{caption}}}\\label{{{label}}}\n\\begin{{tabular}}{{{spec}}}\n\\toprule\n"
            + " & ".join(f"\\textbf{{{tex_esc(h)}}}" for h in head) + " \\\\\n\\midrule\n" + body + " \\\\\n\\bottomrule\n\\end{tabular}\n\\end{" + env + "}\n")

tables = {}
rr = rule_rows()
tables["RULES"] = (["Family", "IDs", "#", "Checks"], rr, "llrp{9.5cm}", True, f"Rule families ({len(S.RULES)} rules; all listed by \\texttt{{--list-rules}}).", "tab:rules")
mut_rows = [(f, str(fam[f]["ops"]), str(fam[f]["mutants"]), str(fam[f]["detected"]), str(fam[f]["collateral"])) for f in FAM_ORDER if f in fam]
mut_rows.append(("Total", str(len(mut["operators"])), str(mut["total_mutants"]), str(mut["detected"]), str(sum(v["collateral_mutants"] for v in mut["operators"].values()))))
tables["MUT"] = (["Fault family", "Ops", "Mutants", "Detected", "Collat."], mut_rows, "lrrrr", False, "Mutation analysis on synthetic seeds (author-constructed; not accuracy).", "tab:mut")
meta_rows = [(k.replace("_", " "), str(v["cases"]), str(v["invariant"])) for k, v in res["metamorphic"].items()]
tables["META"] = (["Transformation", "Cases", "Invariant"], meta_rows, "lrr", False, "Metamorphic invariance of rule-ID multisets.", "tab:meta")
scal_rows = [(f"{r['components']:,}", f"{r['median_ms']}", str(r["findings"])) for r in res["scalability"]]
tables["SCAL"] = (["Components", "Median ms", "Findings"], scal_rows, "rrr", False, "Scan time versus BOM size (machine dependent).", "tab:scal")

KEYS = {"spdx": 1, "cyclonedx": 2, "ssdf": 3, "ntia": 4, "purl": 5, "sarif": 6, "cra": 7, "cbom": 8}
subs = {"VERSION": S.VERSION, "DATE": datetime.date.today().isoformat(), "TOTAL_MUTANTS": str(mut["total_mutants"]), "N_TESTS": str(n_tests),
        "N_RULES": str(len(S.RULES)), "N_OPS": str(len(mut["operators"])), "LOC": str(loc), "PLATFORM": res["environment"]["platform"].split("-with-")[0], "PYVER": res["environment"]["python"]}
tpl = (ROOT / "paper.template.md").read_text(encoding="utf-8")
for k, v in subs.items():
    tpl = tpl.replace("{{" + k + "}}", v)

# ---- Markdown (also the source for DOCX)
md = tpl
for name, (head, rows, spec, star, cap, lab) in tables.items():
    md = md.replace(f"@@{name}@@", f"**Table.** {cap.replace(chr(92) + 'texttt{--list-rules}', '`--list-rules`')}\n\n" + md_table(head, rows))
md = re.sub(r"\\cite\{([^}]*)\}", lambda m: "[" + ", ".join(str(KEYS[k.strip()]) for k in m.group(1).split(",")) + "]", md)
(ROOT / "paper.md").write_text(md, encoding="utf-8")

# ---- LaTeX (ACM sigconf)
def pandoc(chunk):
    return subprocess.check_output(["pandoc", "-f", "markdown", "-t", "latex", "--wrap=none"], input=chunk.encode()).decode()
head_md, body_md = tpl.split("## 1. Introduction", 1)
abstract = re.search(r"## Abstract\n(.*?)\n\*\*Keywords:", head_md, re.S).group(1).strip()
keywords = re.search(r"\*\*Keywords:\*\* (.*)", head_md).group(1).replace(";", ",")
body_md = "## 1. Introduction" + body_md.split("## References")[0]
body_md = re.sub(r"^(#{1,3})\s+\d+(?:\.\d+)*\.?\s+", r"\1 ", body_md, flags=re.M)
body_md = re.sub(r"^(#{2,3})", lambda m: "#" * (len(m.group(1)) - 1), body_md, flags=re.M)
parts = re.split(r"(@@[A-Z]+@@)", body_md)
tex_body = ""
for part in parts:
    m = re.fullmatch(r"@@([A-Z]+)@@", part)
    if m:
        head, rows, spec, star, cap, lab = tables[m.group(1)]
        tex_body += tex_table(head, rows, spec, star, cap, lab)
    else:
        tex_body += pandoc(part)
tex_body = re.sub(r"\\tightlist\n?", "", tex_body)
bib = r"""\begin{thebibliography}{9}
\bibitem{spdx} SPDX Project. \emph{SPDX Specification}. \url{https://spdx.github.io/spdx-spec/}.
\bibitem{cyclonedx} CycloneDX. \emph{CycloneDX Specification}. \url{https://cyclonedx.org/specification/overview/}.
\bibitem{ssdf} NIST. \emph{Secure Software Development Framework (SSDF), SP 800-218}. \url{https://csrc.nist.gov/pubs/sp/800/218/final}.
\bibitem{ntia} NTIA. \emph{The Minimum Elements for a Software Bill of Materials (SBOM)}, 2021. \url{https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom}.
\bibitem{purl} Package URL Project. \emph{purl specification}. \url{https://github.com/package-url/purl-spec}.
\bibitem{sarif} OASIS. \emph{Static Analysis Results Interchange Format (SARIF) Version 2.1.0}. \url{https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html}.
\bibitem{cra} European Union. \emph{Regulation (EU) 2024/2847 (Cyber Resilience Act)}. \url{https://eur-lex.europa.eu/eli/reg/2024/2847/oj}.
\bibitem{cbom} CycloneDX. \emph{Cryptographic Bill of Materials (CBOM)}. \url{https://cyclonedx.org/capabilities/cbom/}.
\end{thebibliography}
"""
ACM_PREAMBLE = r"""\documentclass[sigconf,nonacm]{acmart}
\settopmatter{printacmref=false,printfolios=true}
\renewcommand\footnotetextcopyrightpermission[1]{}
\providecommand{\tightlist}{}
\newenvironment{Shaded}{}{}
\newenvironment{Highlighting}{}{}
\newcommand{\ExtensionTok}[1]{\texttt{#1}}
\newcommand{\AttributeTok}[1]{#1}
\newcommand{\NormalTok}[1]{#1}
\acmConference[Pre-submission draft]{Pre-submission draft}{2026}{Draft}
\title{IoTBOM Sentinel: Offline Verification of SBOM, CBOM and AI-BOM Claims for IoT Firmware}
\author{Author Name To Be Completed}
\affiliation{\institution{Affiliation To Be Completed}\country{Country}}
\email{[Email address]}
\begin{document}
\begin{abstract}
"""
PREVIEW_PREAMBLE = r"""\documentclass[10pt,twocolumn]{article}

\usepackage{booktabs,url,hyperref}
\usepackage[margin=0.7in,columnsep=0.25in]{geometry}
\providecommand{\tightlist}{}
\newenvironment{Shaded}{}{}
\newenvironment{Highlighting}{}{}
\newcommand{\ExtensionTok}[1]{\texttt{#1}}
\newcommand{\AttributeTok}[1]{#1}
\newcommand{\NormalTok}[1]{#1}
\title{IoTBOM Sentinel: Offline Verification of SBOM, CBOM and AI-BOM Claims for IoT Firmware}
\author{Author Name To Be Completed\\Affiliation To Be Completed}
\date{Preview layout (not the official ACM template)}
\begin{document}
\maketitle
\begin{abstract}\noindent
"""

def assemble(preamble, acm):
    kw = r"\keywords{" + keywords + r"}" + "\n\\maketitle\n" if acm else r"\noindent\textbf{Keywords:} " + keywords + "\n"
    return preamble + pandoc(abstract).strip() + "\n\\end{abstract}\n" + kw + tex_body + "\n" + bib + "\\end{document}\n"

def compile_tex(name):
    for _ in range(2):
        r = subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", name + ".tex"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            print(r.stdout.decode()[-3000:]); sys.exit(1)
    for ext in ("aux", "log", "out"):
        (ROOT / f"{name}.{ext}").unlink(missing_ok=True)

(ROOT / "paper-acm.tex").write_text(assemble(ACM_PREAMBLE, True), encoding="utf-8")
have_acm = bool(subprocess.run(["kpsewhich", "acmart.cls"], stdout=subprocess.PIPE, universal_newlines=True).stdout.strip())
for old in ("IoTBOM_Sentinel_ACM_Draft.pdf", "IoTBOM_Sentinel_Preview.pdf", "paper-acm.pdf", "paper-preview.pdf"):
    (ROOT / old).unlink(missing_ok=True)
if have_acm:
    compile_tex("paper-acm")
    (ROOT / "paper-acm.pdf").rename(ROOT / "IoTBOM_Sentinel_ACM_Draft.pdf")
    print("built IoTBOM_Sentinel_ACM_Draft.pdf (ACM sigconf)")
else:
    (ROOT / "paper-preview.tex").write_text(assemble(PREVIEW_PREAMBLE, False), encoding="utf-8")
    compile_tex("paper-preview")
    (ROOT / "paper-preview.pdf").rename(ROOT / "IoTBOM_Sentinel_Preview.pdf")
    (ROOT / "paper-preview.tex").unlink()
    print("acmart.cls not installed here: built IoTBOM_Sentinel_Preview.pdf with a generic two-column layout; "
          "compile paper-acm.tex on a machine with the ACM template (TeX Live package 'acmart') for the real format")
subprocess.run(["pandoc", "paper.md", "-o", "IoTBOM_Sentinel_Research_Draft.docx"], cwd=ROOT, check=True)
