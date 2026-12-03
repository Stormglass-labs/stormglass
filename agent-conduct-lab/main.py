# smoke_test.py - proves Python can drive the local model via Ollama
import ollama

MODEL = "qwen2.5:7b"

reply = ollama.chat(
    model=MODEL,
    messages=[
        {"role": "user", "content": "In one sentence, what is a kill switch for an AI agent?"}
    ],
)
print(reply["message"]["content"])