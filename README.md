# pdf-lens

**Zero-dependency PDF binary forensic dissector, incremental-update / Shadow-Attack detector, failed-redaction leak auditor, cross-PDF differ, and SARIF/HTML reporter.**

零依赖（纯 Python 标准库）PDF 二进制取证解析器：支持增量更新与签名 Shadow Attack 阴影攻击检测、假涂黑/隐藏文本泄密审计、恶意动作与内嵌载荷扫描、跨 PDF 结构化对比，以及 SARIF 2.1.0 / 交互式 HTML 取证报告生成。

---

## Motivation / 设计动机

PDF files are binary object graphs supporting incremental updates, compressed object streams (`ObjStm`), embedded JavaScript, remote UNC/SMB paths, attachments, and layered graphics operators. Many real-world incidents stem from:
1. **Failed Redactions (假涂黑泄密)**: Drawing a black rectangle or opaque image *over* text in a viewer without removing the underlying PDF text operators (`Tj`/`TJ`).
2. **Post-Signature Incremental Updates (Shadow Attacks)**: Appending a new `%%EOF` revision outside a digital signature's `/ByteRange` to alter displayed content while keeping the original signature intact.
3. **Metadata Sanitization Gaps (`/Info` vs XMP)**: Stripping `/Author` from the classic `/Info` dictionary while leaving author history and local filesystem paths (`C:\Users\...`) inside the `/Metadata` XMP XML stream.
4. **Active Threats & Polyglots**: `/Launch`, obfuscated `/JavaScript`, `/OpenAction`/`/AA`, `/XFA`, NTLM-leaking `\\server\share` / `file://` URIs, disguised `MZ`/ELF attachments, and polyglot bytes before `%PDF-`.

`pdf-lens` performs all structural parsing, stream decompression, content-stream graphics simulation, and forensic auditing in **pure Python 3.10+ stdlib**—avoiding C/C++ parser memory-corruption risks on untrusted PDFs and requiring zero external runtime dependencies.

---

## Key Features / 核心特性

- **Pure-Python Binary & Object Graph Parser (`parser.py`, `filters.py`)**:
  - Classic `xref` tables, Hybrid-reference `/XRefStm`, and PDF 1.5+ `/Type /XRef` streams.
  - Compressed Object Streams (`/Type /ObjStm`) unpacking.
  - Built-in stream decoders: `FlateDecode` (bounded against decompression bombs), `ASCIIHexDecode`, `ASCII85Decode`, `RunLengthDecode`, `LZWDecode`, plus TIFF (`Predictor=2`) and PNG (`Predictor=10..15`) row reconstruction.
  - Polyglot leading-byte, trailing-data, stream `/Length` mismatch, and cyclic `/Pages` tree detection.
- **Incremental Revision Time-Machine & Shadow Attack Verifier (`revisions`, `PDF-SIG-001`)**:
  - Reconstructs `Rev 0..N` across `startxref` / `%%EOF` boundaries with per-revision added, overwritten, and deleted objects.
  - Audits `/Type /Sig` `/ByteRange` coverage against file length and flags post-signature incremental updates.
- **Graphics-State Content Simulator & Failed-Redaction Detector (`content.py`, `redactions`)**:
  - Simulates CTM (`cm`), text matrices (`Tm`, `Td`, `TD`, `T*`), `Tf`, `Tr`, fill colors (`rg`, `g`, `k`), paths (`re`, `m`, `l`, `f`, `B`), Form/Image XObjects (`Do`), and Optional Content Groups (`BDC`/`EMC`).
  - Detects **overlaid opaque rectangles/images** covering text drawn earlier (while avoiding false positives on light text intentionally drawn *on top* of dark banners), **invisible rendering mode (`3 Tr`)**, **white-on-white text**, **microscopic text (`< 1.5pt`)**, **off-page text**, and **hidden `OFF` OCG layers**.
- **Active Threat, URI & Attachment Scanner (`analyzers.py`)**:
  - Detects `/Launch`, `/JavaScript`/`/JS` (with obfuscation/exploit API heuristics), `/OpenAction`, `/AA`, `/SubmitForm`, `/GoToR`, `/XFA`, and `/RichMedia`.
  - Flags NTLM-leaking UNC/`smb://`/`file://` URIs, `javascript:`/`data:` schemes, IP-literal hosts, and Punycode IDN domains.
  - Sniffs embedded `/Filespec` payloads via magic bytes (`MZ`, `\x7fELF`, `Mach-O`, `PK\x03\x04`, `%PDF-`, HTML/scripts) and computes SHA-256 hashes.
  - Cross-checks `/Info` vs `/Metadata` XMP streams for scrubbing inconsistencies and local path leaks.
- **Cross-PDF Structural Differ (`diff`)**:
  - Compares two PDFs across objects, revisions, metadata, URIs, attachments, findings, and per-page text similarity.
- **Multi-Format Reporting & Safe Artifact Extraction (`reporters.py`, `extract`)**:
  - Terminal ANSI report, JSON, **SARIF 2.1.0** (GitHub Code Scanning ready), and **self-contained interactive HTML** (zero external CDNs).
  - Safe extraction (`extract`) of attachments, decoded streams, and per-revision PDF snapshots with path-traversal sanitization.

---

## Directory Structure / 项目结构

```text
pdf-lens/
├── .gitignore
├── LICENSE
├── README.md
├── environment.yml
├── pyproject.toml
├── pdf_lens/
│   ├── __init__.py       # Public API & version
│   ├── __main__.py       # `python -m pdf_lens` entrypoint
│   ├── models.py         # Core dataclasses (PdfObject, PdfRevision, RedactionLeak, Finding, AuditReport, DiffReport)
│   ├── filters.py        # Flate, ASCIIHex, ASCII85, RunLength, LZW & PNG/TIFF predictors
│   ├── parser.py         # Binary PDF tokenizer, XRef/ObjStm parser, revision slicer
│   ├── content.py        # Content-stream graphics simulator & redaction-leak detector
│   ├── analyzers.py      # Security, Shadow-Attack, URI, attachment, metadata & crypto engine
│   ├── differ.py         # Cross-PDF structural & content differ
│   ├── reporters.py      # Terminal, JSON, SARIF 2.1.0 & interactive HTML reporters
│   └── cli.py            # CLI subcommands (audit, revisions, redactions, diff, extract)
└── tests/
    ├── conftest.py       # Deterministic programmatic PDF binary builders
    ├── test_filters.py
    ├── test_parser.py
    ├── test_content.py
    ├── test_analyzers.py
    ├── test_differ.py
    ├── test_reporters.py
    └── test_cli.py
```

---

## Installation & Quick Start / 安装与快速开始

### Option 1: Conda (Recommended)

```bash
conda env create -f environment.yml
conda activate pdf-lens
```

Or install directly into an existing Conda/Python 3.10+ environment:

```bash
pip install -e .
```

Zero third-party runtime dependencies are required (`dependencies = []`). You can also invoke directly from the repository root without installing:

```bash
python -m pdf_lens --help
```

---

## Usage Examples / 使用示例

### 1. Full Forensic Audit / 完整取证审计

```bash
# Terminal summary (fails with exit code 2 if HIGH or CRITICAL findings exist)
pdf-lens audit suspect.pdf --fail-on high

# Interactive self-contained HTML report
pdf-lens audit suspect.pdf --format html --output report.html

# SARIF 2.1.0 for GitHub Code Scanning / CI
pdf-lens audit suspect.pdf --format sarif --output results.sarif

# Machine-readable JSON
pdf-lens audit suspect.pdf --format json
```

### 2. Failed-Redaction & Hidden-Text Scan / 假涂黑与隐藏文本检测

```bash
pdf-lens redactions redacted_doc.pdf --fail-on-leak
pdf-lens redactions redacted_doc.pdf --json
```

### 3. Incremental Revision Timeline / 增量更新与篡改历史

```bash
pdf-lens revisions signed_contract.pdf
pdf-lens revisions signed_contract.pdf --json
```

### 4. Cross-PDF Forensic Diff / 跨文件结构与文本对比

```bash
pdf-lens diff baseline.pdf modified.pdf
pdf-lens diff baseline.pdf modified.pdf --format json --output diff.json
```

### 5. Safe Quarantine Extraction / 安全提取附件、解码流与历史快照

```bash
pdf-lens extract suspect.pdf --out-dir ./quarantine --attachments --streams --revisions
```

### 6. Python Library API / Python API 调用

```python
from pdf_lens import audit_pdf, diff_pdfs, parse_pdf_file, report_to_sarif

doc = parse_pdf_file("document.pdf")
report = audit_pdf(doc)

print(f"Risk Score: {report.risk_score}/100 (Grade {report.grade})")
for leak in report.redaction_leaks:
    print(f"Page {leak.page_num} [{leak.reason}]: {leak.leaked_text}")

sarif_json = report_to_sarif(report)
```

---

## Selected Rule Catalog / 检测规则概览

| Rule ID | Severity | Description |
| --- | --- | --- |
| `PDF-SIG-001` | CRITICAL | Post-signature incremental update outside `/ByteRange` (Shadow Attack risk) |
| `PDF-ACT-001` | CRITICAL | External OS `/Launch` command execution action |
| `PDF-ACT-002` | HIGH / CRITICAL | Embedded `/JavaScript` / `/JS` (CRITICAL when obfuscation/exploit APIs detected) |
| `PDF-ACT-003` | HIGH | Automatic `/OpenAction` or `/AA` event triggers |
| `PDF-ACT-005` | HIGH | `/XFA` dynamic XML forms or active multimedia annotations |
| `PDF-URI-001` | CRITICAL | UNC (`\\server\share`), `smb://`, or `file://` URI (NTLM leak risk) |
| `PDF-EMB-001` | CRITICAL | Embedded executable/script payload or extension-magic mismatch |
| `PDF-RED-001` | HIGH | Failed redaction: text covered by opaque rectangle or image overlay |
| `PDF-RED-002` | MEDIUM | Hidden text (`3 Tr` invisible, white-on-white, `<1.5pt`, off-page, or `OFF` OCG) |
| `PDF-PRIV-001` | MEDIUM | `/Info` vs XMP metadata scrubbing discrepancy |
| `PDF-CRYPTO-001` | HIGH | Legacy weak RC4 encryption (`/V <= 2`) |
| `PDF-STRUCT-001` | HIGH | Leading non-PDF bytes before `%PDF-` header (polyglot risk) |

---

## Running Tests / 运行测试

```bash
# Using Conda base or environment Python
pytest
```

All 24 unit and end-to-end CLI tests construct valid PDF binaries programmatically in memory/temp directories—no external binary blobs required.

---

## License / 开源协议

MIT License © 2026 [Andyt2666](https://github.com/Andyt2666). See [LICENSE](LICENSE) for details.
