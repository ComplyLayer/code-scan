#!/usr/bin/env python3
"""
ComplyLayer in-pipeline code scanner.

Runs inside YOUR CI. Reads your source locally to find AI usage — dependencies,
provider endpoints, model IDs, LLM call-sites, agents, self-hosted models and AI
deployments (IaC) — and sends ONLY the findings (signal type + identifier + file
path) to ComplyLayer. Your source code never leaves your infrastructure.

Usage:
    COMPLYLAYER_TOKEN=cls_xxx python complylayer_scan.py [--repo owner/name] [--path .]

Env:
    COMPLYLAYER_TOKEN   (required) an in-pipeline scan token from ComplyLayer
    COMPLYLAYER_API     (optional) API base, default https://app.complylayer.com
"""
import json
import os
import re
import sys
import urllib.request

# ── Ruleset (kept small; the backend registry is authoritative for metadata) ──
AI_PACKAGES = {
    'openai', '@anthropic-ai/sdk', 'anthropic', 'cohere', 'google-generativeai',
    '@google/generative-ai', 'mistralai', 'groq', 'together', 'replicate',
    '@aws-sdk/client-bedrock-runtime', '@azure/openai', 'langchain', 'langchain-core',
    'langgraph', 'llama-index', 'llamaindex', 'crewai', 'autogen', 'haystack-ai',
    'transformers', 'sentence-transformers', 'huggingface_hub', 'torch', 'tensorflow',
    'ollama', 'pinecone', 'pinecone-client', 'weaviate-client', 'chromadb',
    'qdrant-client', 'pgvector',
}
ENDPOINTS = ['api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com',
             'bedrock-runtime', 'openai.azure.com', 'api.cohere.ai', 'api.mistral.ai',
             'api.groq.com', 'openrouter.ai']
MODEL_IDS = ['gpt-4', 'gpt-3.5', 'text-embedding-3', 'claude-3', 'claude-sonnet',
             'gemini-1.5', 'gemini-2', 'mistral-large']
CALL_SITES = [
    r'chat\.completions\.create', r'\.messages\.create', r'\.embeddings\.create',
    r'ChatOpenAI\(', r'ChatAnthropic\(', r'generate_content\(', r'GenerativeModel\(',
]
TOOL_HINTS = ['tool_calls', 'tool_choice', 'bind_tools', 'function_call', 'tools=[', '@tool']
ARTIFACT_EXTS = ('.safetensors', '.gguf', '.onnx', '.pt', '.pkl', '.h5')
IAC_HINTS = {'aws_bedrock': 'bedrock-runtime', 'bedrockruntime': 'bedrock-runtime',
             'azurerm_cognitive': 'openai.azure.com', 'google_vertex': 'generativelanguage.googleapis.com',
             'aiplatform': 'generativelanguage.googleapis.com', 'sagemaker': 'bedrock-runtime'}

MANIFESTS = ('package.json', 'requirements.txt', 'pyproject.toml', 'go.mod')
SRC_EXT = ('.py', '.js', '.ts', '.tsx', '.jsx', '.go', '.java', '.rb', '.rs', '.php',
           '.cs', '.tf', '.yaml', '.yml')
SKIP_DIRS = {'.git', 'node_modules', 'vendor', 'dist', 'build', '.next', '__pycache__',
             '.venv', 'venv', 'target'}
MAX_BYTES = 2_000_000


def norm_pkg(n):
    n = n.strip().lower().strip('"\',')
    for sep in ('==', '>=', '<=', '~=', '!=', '>', '<', '[', ' '):
        if sep in n:
            n = n.split(sep)[0]
    at = n.find('@', 1)
    if at > 0:
        n = n[:at]
    return n.strip()


def deps_from(fn, text):
    names = []
    if fn.endswith('package.json'):
        try:
            d = json.loads(text)
            for k in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
                names += list((d.get(k) or {}).keys())
        except Exception:
            pass
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith('#') and not line.startswith('-'):
                names.append(line)
    return names


def scan_path(root):
    signals = {}

    def add(stype, ident, path):
        signals.setdefault((stype, ident.lower()), {'signal_type': stype, 'identifier': ident, 'file_path': path})

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            rel = os.path.relpath(os.path.join(dirpath, f), root)
            if f.endswith(ARTIFACT_EXTS):
                add('artifact', os.path.splitext(f)[1], rel)
                continue
            is_manifest = f in MANIFESTS
            if not is_manifest and not f.endswith(SRC_EXT) and f != 'Dockerfile':
                continue
            fp = os.path.join(dirpath, f)
            try:
                if os.path.getsize(fp) > MAX_BYTES:
                    continue
                with open(fp, 'r', encoding='utf-8', errors='ignore') as fh:
                    text = fh.read()
            except Exception:
                continue

            if is_manifest:
                for raw in deps_from(f, text):
                    if norm_pkg(raw) in AI_PACKAGES:
                        add('dependency', norm_pkg(raw), rel)
            low = text.lower()
            for e in ENDPOINTS:
                if e in low:
                    add('endpoint', e, rel)
            for m in MODEL_IDS:
                if m in low:
                    add('model_id', m, rel)
            for pat in CALL_SITES:
                if re.search(pat, text):
                    add('call_site', pat.replace('\\', '').replace('(', ''), rel)
            if any(h in text for h in TOOL_HINTS):
                add('call_site', 'tool_call', rel)
            for h, ep in IAC_HINTS.items():
                if h in low:
                    add('endpoint', ep, rel)
    return list(signals.values())


def main():
    token = os.environ.get('COMPLYLAYER_TOKEN')
    if not token:
        sys.exit('COMPLYLAYER_TOKEN is required')
    api = os.environ.get('COMPLYLAYER_API', 'https://app.complylayer.com').rstrip('/')
    args = sys.argv[1:]
    repo = os.environ.get('GITHUB_REPOSITORY', '')
    path = '.'
    if '--repo' in args:
        repo = args[args.index('--repo') + 1]
    if '--path' in args:
        path = args[args.index('--path') + 1]
    if not repo:
        repo = os.path.basename(os.path.abspath(path))

    signals = scan_path(path)
    print(f'ComplyLayer: {len(signals)} AI signal(s) in {repo}')

    body = json.dumps({'repo': repo, 'signals': signals}).encode()
    req = urllib.request.Request(
        f'{api}/api/codescan/findings/ingest/', data=body, method='POST',
        headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            print('ComplyLayer:', resp.read().decode())
    except urllib.error.HTTPError as e:
        sys.exit(f'ComplyLayer ingest failed ({e.code}): {e.read().decode()[:200]}')


if __name__ == '__main__':
    main()
