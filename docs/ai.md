# AI Assistant (Optional)

VIGILO includes an optional assistant that answers questions about your data in the web app and through the API. It is off by default.

## What It Does

- Answers questions in natural language, for example which critical findings on internet-facing assets are overdue.
- Calls read-only tools that query VIGILO data within the caller's scope and tenant. The assistant cannot change findings, assets or settings.
- Shows which tools it called and a summary of each result, so you can check its answer.

## Privacy

The model runs on Ollama, on infrastructure you control. VIGILO sends prompts and tool results to that Ollama server only. Nothing is sent to a hosted model provider.

## Enabling It

The assistant needs three things: the setting `AI_ENABLED=true`, a running Ollama service, and a model downloaded to that service.

1. Start the stack with the `ai` compose profile and the setting enabled:

   ```sh
   AI_ENABLED=true docker compose --profile ai up -d
   ```

2. Download the model into the Ollama service:

   ```sh
   docker compose exec ollama ollama pull llama3.1:8b
   ```

3. Open the assistant in the web app, or call `POST /api/v1/ai/chat`.

The Ollama address is set with `OLLAMA_URL` (default `http://ollama:11434`), and the model with `OLLAMA_MODEL` (default `llama3.1:8b`). Choose a model that fits the memory of the host. Smaller models answer faster and need less memory, but give weaker answers.

## API

`POST /api/v1/ai/chat` takes the conversation so far:

```json
{ "messages": [ { "role": "user", "content": "Which KEV findings are overdue?" } ] }
```

It returns `{ "reply", "toolCalls" }`, where each tool call has `tool`, `args` and `resultSummary`. When `AI_ENABLED` is false, the endpoint returns 404 with `{ "error": "AI assistant is disabled" }`.

## Limits

- Answers come from a local model and can be wrong. Check any figure against the finding or the export before you act on it.
- The assistant does not replace review by an analyst.
