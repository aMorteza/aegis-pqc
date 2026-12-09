- Any model, hosted or local, over either wire protocol. `--provider anthropic-compat --base-url URL --model M`
  reaches any endpoint that speaks the Anthropic Messages protocol. Its key comes only from
  `AEGIS_ANTHROPIC_COMPAT_API_KEY`, so Anthropic credentials are never sent to a third-party endpoint.
- New named endpoints: `openrouter`, `groq`, `mistral`, `deepseek`, `xai`, `together` (hosted) and `lmstudio`, `vllm`,
  `llamacpp` (local), alongside `openai`, `gemini` and `ollama`.
- `--api-key-env VAR` chooses which environment variable holds an endpoint's key.
