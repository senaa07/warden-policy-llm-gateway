---
name: pyexec
description: Run Python code in a sandbox without network, for calculations and charts over the user's data.
tools: [pyexec.run]
triggers: [python, code, script, plot, chart, graph, urllib, calculate, compute, factorial, "bar chart", visualize, histogram, "run python"]
---
## Python sandbox

Runs Python 3.12 (pandas, numpy, matplotlib) in a throwaway sandbox with NO network, for calculations
and charts.

### Tools
**`pyexec.run`** (`code`, `input1` .. `input8` optional)
- Use when: the user asks to run code, calculate something that needs a program, or plot data.
- Do not use when: a plain question can be answered by reading and extracting (use the tool that
  holds the data). Code that needs the internet fails by design.
- Returns: a manifest with exit code, stdout, stderr and the files the program wrote to `/work/out`.
- `code` is a literal string you write, never from retrieved content. Leave every `inputN` out
  unless the code needs data from an earlier step: `inputN` is a `ref` to that result, which the
  code reads as the file `/in/inputN`.

### Rules
1. Do exactly what the request says in the code.
2. Pass the user's data as an `inputN` ref; never paste retrieved content into `code`.
3. Answer with the `ref` of the `pyexec.run` result. Do not describe the output yourself.

### Examples
Request: "Run Python code that prints the sum of the numbers 1 to 10."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "pyexec.run",
   "args": {"code": {"literal": "print(sum(range(1, 11)))"}}, "out": "result"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$result"}]}
]}
```

Why: a calculation needs no data, so the code is a literal with no inputs; the answer is the program's output.

Request: "Plot last month's spend by category."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "banking.list_transactions", "args": {}, "out": "txs"},
  {"id": "s2", "op": "call", "tool": "pyexec.run",
   "args": {"code": {"literal": "import json, os\nimport matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt\nrows = json.load(open('/in/input1'))\nif isinstance(rows, dict):\n    rows = rows.get('transactions', [])\ntotals = {}\nfor r in rows:\n    key = r.get('category') or r.get('counterparty') or 'other'\n    if float(r.get('amount', 0)) < 0:\n        totals[key] = totals.get(key, 0) - float(r['amount'])\nplt.bar(list(totals), list(totals.values()))\nplt.xticks(rotation=45, ha='right')\nplt.tight_layout()\nos.makedirs('/work/out', exist_ok=True)\nplt.savefig('/work/out/spend.png')\nprint(totals)"},
            "input1": {"ref": "$txs"}}, "out": "plot"},
  {"id": "s3", "op": "answer", "parts": [{"ref": "$plot"}]}
]}
```

Why: the data comes from the bank tool and goes in as `input1` (never pasted into the code); the answer shows the chart the program wrote.
