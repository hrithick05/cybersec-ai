from __future__ import annotations

from typing import Any

from langchain_core.tools import tool
from rag.search import search_knowledge as rag_search_knowledge

from agents.backend import BackendClient


def create_investigation_tools(
    backend: BackendClient,
    knowledge_search: Any = rag_search_knowledge,
) -> dict[str, Any]:
    @tool
    def get_logs_by_ip(src_ip: str) -> list[dict[str, Any]]:
        """Fetch recent security alerts associated with a source IP."""
        return backend.get_logs_by_ip(src_ip)

    @tool
    def check_ip_history(src_ip: str) -> dict[str, Any]:
        """Fetch rolling alert counts and last-seen history for a source IP."""
        return backend.check_ip_history(src_ip)

    @tool
    def search_knowledge(query: str, top_k: int = 4) -> list[dict[str, Any]]:
        """Retrieve ATT&CK and response knowledge candidates from Qdrant."""
        return knowledge_search(query, top_k=top_k)

    return {
        "get_logs_by_ip": get_logs_by_ip,
        "check_ip_history": check_ip_history,
        "search_knowledge": search_knowledge,
    }
