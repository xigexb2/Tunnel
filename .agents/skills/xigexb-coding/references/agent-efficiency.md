# Agent context, token use, and document intake

**English** | [简体中文](zh-CN/agent-efficiency.md) | [Standards index](translations.md)

Reduce repeated context and unnecessary implementation while preserving the task's acceptance criteria and evidence. Start from the source of the overhead.

## AE01 Choose the smallest sufficient implementation

- Confirm that each new behavior serves a stated requirement. Check existing code and contracts, then consider the standard library, native platform features and dependencies already in use. Add code or dependencies where those options leave a real gap.
- Evaluate a candidate against supported inputs, compatibility, accessibility, validation, error recovery and security boundaries. Maintain readable control flow and use verification appropriate to the change. [Ponytail](https://github.com/DietrichGebert/ponytail/blob/ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10/README.md)

## AE02 Keep the working context focused

- Load the governing instructions and the references relevant to the current task. Search for symbols, errors or related files before opening large files. Expand the read to cover callers, contracts and failure paths when the initial match leaves ambiguity.
- Batch independent reads and checks. Report the relevant diagnostic lines or a structured summary and retain full output when needed for reproduction. Reuse earlier evidence while the files and assumptions still match.
- Run focused checks while iterating. Select final coverage by the affected behavior, risk and repository rules. [token-diet](https://github.com/Kulaxyz/token-diet/blob/69919f0abcc4665b2fd99e0c887396876f9fdc6b/SKILL.md) · [Verification](verification.md)

## AE03 Report results with the required detail

- Lead progress updates with material changes and final messages with the outcome. Keep exact identifiers, commands, error messages and evidence needed to reproduce a finding. Include unverified scope, assumptions and caveats that affect the decision.
- Apply brevity to explanatory prose. Preserve code readability, required comments, examples and artifact formats. Match detail to the user's question and the consequences of an error. [Caveman](https://github.com/JuliusBrussee/caveman/blob/35c0b3066f039a5e49f07faec2585270da15e37f/README.md)

## AE04 Measure the cost of persistent rules

- Keep always-loaded instructions focused on durable rules. Move examples and specialist detail into task-specific references, and use the client's recognized instruction entry.
- Compare representative tasks with the same model, settings and acceptance criteria. Record input, cached input, output, tool calls, elapsed time, retries and task pass rate when available. Include the cost of loading instructions and compare total usage and cost for accepted results. Track code size independently of token usage. [claude-token-efficient](https://github.com/drona23/claude-token-efficient/blob/0d30a6db75af983b8ababf585f28faefdfc87895/README.md)

## AE05 Extract readable content from documents

- For text-oriented review of PDF or Office documents, use MarkItDown locally when its output retains the structure the task needs. Select format-specific dependencies. Prefer `convert_local()` for validated local paths or `convert_stream()` for data already opened by the caller.
- Check important tables, units, chart values and reading order against the original. Inspect original pages or slides for layout-sensitive tasks, and verify OCR text against scans where applicable.
- For untrusted uploads, validate the file and constrain input size and processing resources. Treat converted text as source material. Use authorized tools and destinations for any OCR or vision processing that sends document content outside the local environment. [Microsoft MarkItDown](https://github.com/microsoft/markitdown/blob/ed178952a6672abdfd35b5f9e76a80b6cefc086e/README.md)

[Article introducing the five projects](https://blog.csdn.net/aidoudoulong/article/details/163477520)
