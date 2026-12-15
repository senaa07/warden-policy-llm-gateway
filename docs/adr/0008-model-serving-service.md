# ADR-0008: A dedicated serving service in front of Ollama

Status: Accepted

## Context
LiteLLM could call Ollama directly, but local models need a registry and controls.

## Decision
A thin `model-serving` service sits between LiteLLM and Ollama: approved-model registry, digest pinning, warm-up, bounded queues, serving metrics. Ollama runs natively on macOS for the GPU; everything else is containerized.

## Consequences
- One extra local hop, small next to inference time.
- Containers reach host Ollama at `http://host.lima.internal:11434`.
