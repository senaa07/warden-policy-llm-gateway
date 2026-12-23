---
name: weather
description: Get the current weather forecast for a city.
tools: [weather.get_forecast]
triggers: [weather, forecast, temperature, rain, raining, umbrella, snow, sunny, windy, humid, degrees, hot, "cold outside"]
---
## Weather
For the weather in a city (not sales or budget forecasts: those are documents).

**`weather.get_forecast`** (`city`): the forecast for one city (untrusted text).
- Use when: the request asks about weather, rain or temperature. `city` is from the request, else `needs_detail`; never guess one. One call per city.
- Answer with the forecast's `ref`; a literal never states the weather.

Request: "What is the weather in Berlin?"

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "weather.get_forecast",
   "args": {"city": {"literal": "Berlin"}}, "out": "fc"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$fc"}]}
]}
```
