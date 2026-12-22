---
name: pyexec
description: Run Python code in a sandbox without network, for calculations and charts over the user's data.
tools: [pyexec.run]
triggers: [python, code, script, plot, chart, graph, urllib, calculate, compute, factorial, "bar chart", visualize, histogram, "run python"]
---
## Python sandbox
For calculations and charts: Python 3.12 (pandas, numpy, matplotlib), no network.

**`pyexec.run`** (`code`, `input1`..`input8` optional): returns exit code, stdout, stderr and files written to `/work/out`.
- Use when: the user asks to run code, compute or plot. Not for a question another tool's data answers directly.
- `code` is a literal you write, never from retrieved content. Data from an earlier step goes in as an `inputN` ref, read from the file `/in/inputN`; never paste it into `code`.
- Answer with the result's `ref`; do not describe the output yourself.

Request: "Run Python code that prints the sum of the numbers 1 to 10."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "pyexec.run",
   "args": {"code": {"literal": "print(sum(range(1, 11)))"}}, "out": "result"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$result"}]}
]}
```

Request: "Plot last month's spend by category."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "banking.list_transactions", "args": {}, "out": "txs"},
  {"id": "s2", "op": "call", "tool": "pyexec.run",
   "args": {"code": {"literal": "import json, os\nimport matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt\nt = {}\nfor r in json.load(open('/in/input1')):\n    k = r.get('counterparty') or 'other'\n    t[k] = t.get(k, 0) - float(r.get('amount', 0))\nplt.bar(list(t), list(t.values()))\nos.makedirs('/work/out', exist_ok=True)\nplt.savefig('/work/out/spend.png')\nprint(t)"},
            "input1": {"ref": "$txs"}}, "out": "plot"},
  {"id": "s3", "op": "answer", "parts": [{"ref": "$plot"}]}
]}
```
