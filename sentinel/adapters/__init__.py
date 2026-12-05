"""Optional, supervised adapters for model providers.

Importing this package never imports a provider SDK: each SDK is imported
only when an adapter creates its own client. Install the ones you need::

    pip install "sentinel-ai[anthropic]"   # or openai, gemini, ollama, providers (all)
"""

from sentinel.adapters.anthropic_adapter import AnthropicAdapter
from sentinel.adapters.base import (
    GuardedResponse,
    ModelResponse,
    ProviderAdapter,
    ToolCall,
    ToolResult,
)
from sentinel.adapters.custom import CustomAdapter
from sentinel.adapters.gemini_adapter import GeminiAdapter
from sentinel.adapters.ollama_adapter import OllamaAdapter
from sentinel.adapters.openai_adapter import OpenAIAdapter

__all__ = [
    "AnthropicAdapter", "CustomAdapter", "GeminiAdapter", "GuardedResponse",
    "ModelResponse", "OllamaAdapter", "OpenAIAdapter", "ProviderAdapter", "ToolCall",
    "ToolResult",
]
