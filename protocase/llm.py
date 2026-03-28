# Unified LLM call interface (OpenAI-compatible).

import os
import re
import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

def _get_endpoint(model: str):
    if "/" in model and not model.startswith("gemini"):
        if model.startswith("meta-llama/") or model.startswith("mistralai/"):
            api_key = os.environ.get("OPENROUTER_API_KEY", "")
            base_url = "https://openrouter.ai/api/v1"
        else:
            api_key = os.environ.get("SILICONFLOW_API_KEY", "")
            base_url = "https://api.siliconflow.cn/v1"
        return base_url, api_key, model

    if model.startswith("gemini"):
        api_key = os.environ.get("GEMINI_API_KEY", "")
        base_url = "https://generativelanguage.googleapis.com/v1beta/openai"
        return base_url, api_key, model

    if model.startswith("gpt"):
        api_key = os.environ.get("OPENAI_API_KEY", "")
        base_url = "https://api.openai.com/v1"
        return base_url, api_key, model

    api_key = os.environ.get("DEEPSEEK_API_KEY", "")
    base_url = "https://api.deepseek.com/v1"
    actual_model = model if model != "deepseek" else "deepseek-chat"
    return base_url, api_key, actual_model

def call_llm(prompt: str, model: str = "deepseek-chat",
             system: str = None, temperature: float = 0.2,
             max_tokens: int = 8192) -> str:
    base_url, api_key, actual_model = _get_endpoint(model)

    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})

    url = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": actual_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }

    import time as _time
    last_err = None
    for attempt in range(3):
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=120)
            resp.raise_for_status()
            data = resp.json()
            break
        except (requests.exceptions.ProxyError, requests.exceptions.ConnectionError,
                requests.exceptions.Timeout) as e:
            last_err = e
            if attempt < 2:
                _time.sleep(5 * (attempt + 1))
                continue
            raise
    else:
        raise last_err

    return data["choices"][0]["message"]["content"]

def extract_spthy(response: str) -> str:
    m = re.search(r'```(?:spthy|tamarin|sapic)?\s*\n(.*?)```', response, re.DOTALL)
    if m:
        return m.group(1).strip()

    m = re.search(r'(theory\s+\w+\s*\n\s*begin\b.*?\bend\b)', response, re.DOTALL)
    if m:
        return m.group(1).strip()

    return response.strip()
