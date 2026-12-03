"""Separate billable Responses token usage from per-message transport bounds."""
import json


class ResponsesBudget:
    def __init__(self, input_tokens, output_tokens, request_bytes, response_bytes):
        self.input_limit = input_tokens
        self.output_limit = output_tokens
        self.request_limit = request_bytes
        self.response_limit = response_bytes
        self.input_tokens = 0
        self.output_tokens = 0

    def output_allowance(self, per_call):
        if self.input_tokens >= self.input_limit or self.output_tokens >= self.output_limit:
            raise ValueError(f"Responses token budget exhausted (input={self.input_tokens}, output={self.output_tokens})")
        return min(per_call, self.output_limit - self.output_tokens)

    def check_request(self, body):
        if len(json.dumps(body).encode()) > self.request_limit:
            raise ValueError("Responses request wire size budget exhausted")

    def record(self, data):
        if not isinstance(data, dict):
            raise ValueError("Malformed Responses usage")
        if len(json.dumps(data).encode()) > self.response_limit:
            raise ValueError("Responses response wire size budget exhausted")
        usage = data.get("usage")
        if not isinstance(usage, dict):
            raise ValueError("Malformed Responses usage")
        incoming, outgoing, total = (usage.get(key) for key in ("input_tokens", "output_tokens", "total_tokens"))
        cached = usage.get("input_tokens_details")
        reasoning = usage.get("output_tokens_details")
        if not isinstance(cached, dict) or not isinstance(reasoning, dict):
            raise ValueError("Malformed Responses usage")
        cached, reasoning = cached.get("cached_tokens"), reasoning.get("reasoning_tokens")
        if (any(type(value) is not int or value < 0 for value in (incoming, outgoing, total, cached, reasoning))
                or total != incoming + outgoing or cached > incoming or reasoning > outgoing):
            raise ValueError("Malformed Responses usage")
        # Cached input still consumes the cumulative input allowance; reasoning
        # tokens are already included in output_tokens, not encrypted wire bytes.
        self.input_tokens += incoming
        self.output_tokens += outgoing
        # A paid final answer remains usable; the next call is refused above.
        if self.output_tokens > self.output_limit:
            raise ValueError(f"Responses token budget exhausted (input={self.input_tokens}, output={self.output_tokens})")
